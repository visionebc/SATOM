"""Plugin Studio > Apps -- the steps of the folder "My services".

For the people who run the applications, not for the WAF team: how their
services are doing, why a request was blocked, and what they can ask for or do
themselves. The apps are plugins (``my-services``, ``why-blocked``,
``exception-request``, ``backend-maintenance``, ``service-request``,
``my-certificates``, ``service-report``); the pages the WAF team uses for the
same things are ``views.service_owners``.

WHOSE SERVICE
-------------
Every step takes the PERSON FROM THE RUN and the service from
:func:`.service_owners.resolve`, on the server: a typed key of somebody else's
service answers exactly like one that does not exist. No permission of the
console is asked, because the people who use these apps have none; owning the
service is the permission. Someone of the WAF team (``network.view``) reaches
the services of the devices they may see.

The two ``traffic_shift`` steps (app ``traffic-shift``, folder Services) are for
the WAF team: they ask for ``config_write`` and reach the same list of services.

A refusal ("the last server that answers", "already asked") is an answer, not
a failed run: the value carries ``ok`` = false and ``message``.

What an owner never gets: the device's name or address, rule numbers, another
client's address, who changed something.
"""
from __future__ import annotations

import re

from . import service_owners as SO
from . import studio_flow as F

GROUP = "satom"
KIND_KEYS = ("my_services", "service_health", "service_dns_search", "why_blocked",
             "exception_request", "backend_maintenance", "service_request",
             "certificate_renewal", "my_requests", "service_report", "traffic_shift_look",
             "traffic_shift")
WRITE_KINDS = ("exception_request", "backend_maintenance", "service_request",
               "certificate_renewal", "traffic_shift")
DEVICE_KINDS = ("backend_maintenance", "traffic_shift")
DEFAULT_SAVE_AS = {"my_services": "services", "service_health": "health",
                   "service_dns_search": "found", "why_blocked": "block",
                   "exception_request": "request", "backend_maintenance": "maintenance",
                   "service_request": "request", "certificate_renewal": "request",
                   "my_requests": "requests", "service_report": "report",
                   "traffic_shift_look": "look", "traffic_shift": "shift"}
MAX_SERVICES = 200
ENDED = {"returned": "The server takes requests again.",
         "changed": "Somebody changed this server by hand meanwhile. SATOM did not overwrite it.",
         "gone": "This server is no longer on the device."}
SERVICE_HELP = "The key of one of the person's services: {{ form.service }}, from my_services."


def kinds() -> list:
    P, K = F.Param, F.Kind
    service = lambda: P("service", "Service", required=True, help=SERVICE_HELP)  # noqa: E731
    block = lambda: [  # noqa: E731
        P("url", "Page address", help="e.g. {{ form.url }}"),
        P("client", "Client address", help="Needed unless the reference is given."),
        P("when", "Time (UTC, ISO)", help="Empty = the last 24 hours."),
        P("reference", "Reference of the block page", help="e.g. {{ form.reference }}")]
    shift = lambda: [  # noqa: E731
        P("service", "Service", help=SERVICE_HELP), P("pool", "Pool"),
        P("new", "New servers", "textarea", help="Member ids of the pool, one per line."),
        P("steps", "Steps", help="e.g. 5, 25, 50, 100"),
        P("minutes", "Minutes per step", help="1 to 1440")]
    mail = lambda: P("email", "E-mail for the answer", help="Optional.")  # noqa: E731
    return [
        K("my_services", "My services: the list", GROUP,
          "The services the person who runs the app owns (Administrator > Service owners), each with "
          "its traffic light and one sentence, from SATOM's stored answers: no device is asked. No "
          "assignment = an empty list. The WAF team can also list every service of its devices.",
          [P("search", "Search", help="Part of the name; empty = all."),
           P("scope", "Which", "select", choices=("mine", "all"), default="mine",
             help="all = for the WAF team; for anybody else it is the same as mine."),
           F._save_as("services")]),
        K("service_health", "My services: health of one", GROUP,
          "One service in full: servers, address, certificates and where its DNS names lead. With "
          "Ask the device the answer is new, at most once a minute per service.",
          [service(), P("refresh", "Ask the device (yes / no)", default="no"),
           F._save_as("health")]),
        K("service_dns_search", "My services: which one is behind a name", GROUP,
          "Looks a DNS name or address up and says which of the PERSON'S services it leads to, or "
          "that it leads to none of them. It never says where else it leads.",
          [P("entry", "Name or address", required=True), F._save_as("found")]),
        K("why_blocked", "My services: why was a request blocked", GROUP,
          "Finds one blocked request of the person's service in the attack log SATOM stored, on the "
          "device or in FortiAnalyzer, and says in plain words what stopped it and what usually "
          "fixes it. No rule numbers, no other client's address.",
          [service()] + block() + [F._save_as("block")]),
        K("exception_request", "My services: ask for an exception", GROUP,
          "Finds the blocked request again and asks the WAF team to let it through (Operations > "
          "Requests from owners). Their approval makes a draft with the exception engine.",
          [service()] + block() + [P("reason", "Business reason", "textarea", True), mail(),
                                   F._save_as("request")], writes=True),
        K("backend_maintenance", "My services: take a server out for a while", GROUP,
          "Takes one server of the person's service out of its pool for a chosen time and puts it "
          "back by itself. Refuses the last server that answers and a pool that also works for "
          "somebody else's service.",
          [service(), P("operation", "Operation", "select", choices=("start", "end"),
                        default="start"),
           P("server", "Server", required=True, help="The key of the server, from service_health."),
           P("minutes", "Minutes", help="15, 30, 60, 120 or 240"),
           P("reason", "Reason"), F._save_as("maintenance")], writes=True),
        K("service_request", "My services: ask for a new service", GROUP,
          "Sends the form of a new service to the WAF team. Nothing is created.",
          [P("name", "Full name", required=True, help="e.g. shop.example.com"),
           P("servers", "Servers", "textarea", True, help="address:port, one per line"),
           P("port", "Port", default="443"),
           P("certificate", "Certificate", default="new", help="new or none"),
           P("contact", "Contact", required=True), P("date", "Wanted on (YYYY-MM-DD)"),
           P("reason", "What it is for", "textarea"), mail(), F._save_as("request")], writes=True),
        K("certificate_renewal", "My services: ask for a certificate renewal", GROUP,
          "Tells the WAF team once that a certificate of the person's service must be renewed.",
          [service(), P("certificate", "Certificate", required=True), mail(),
           F._save_as("request")], writes=True),
        K("my_requests", "My services: what I asked for", GROUP,
          "The requests of the person who runs the app, with the answers.",
          [P("kind", "Kind", "select", choices=("", "exception", "new_service", "certificate")),
           F._save_as("requests")]),
        K("service_report", "My services: report of a month", GROUP,
          "Time up (from the stored measurements), blocked attacks by type, certificates and "
          "changes of one service. The PDF is at /a/report.pdf?service=...&month=...",
          [service(), P("month", "Month (YYYY-MM)", help="Empty = this month."),
           F._save_as("report")]),
        K("traffic_shift_look", "Traffic shift: look", GROUP,
          "Moving the traffic of a service to new servers step by step. list: the running and the last "
          "shifts. pools: the pools of a service with servers, weights, health and balancing method, "
          "asked from the device. plan: what every step would write, the real percentages, and why it is "
          "not possible. Changes nothing. Needs config_write.",
          [P("operation", "Operation", "select", choices=("list", "pools", "plan"), default="list")]
          + shift() + [F._save_as("look")]),
        K("traffic_shift", "Traffic shift: do", GROUP,
          "start: store the shift and take the first step; SATOM then watches the service, takes the next "
          "steps and goes back by itself when it gets worse. pause, continue, next, back: for a running "
          "one. Needs config_write.",
          [P("operation", "Operation", "select", choices=("start", "pause", "continue", "next", "back"),
             default="start"), P("shift", "Shift", help="Its id, for a running one.")] + shift()
          + [P("reason", "Reason"), P("seen", "Seen plan", help="The value seen of the plan."),
             P("shared_ok", "The other services of the pool move too (yes / no)", default="no"),
             F._save_as("shift")], writes=True),
    ]


# --------------------------------------------------------------------------- #
def _s(node, ctx, name, default="") -> str:
    v = F.render(F._p(node, name, default), ctx.scope())
    return "" if v is None else str(v).strip()


def _z(at) -> str:
    return at.isoformat(timespec="seconds") + "Z" if at else ""


def _owned(ctx, node) -> SO.Service:
    try:
        return SO.resolve(ctx.user_obj, _s(node, ctx, "service"))
    except SO.OwnerError as exc:
        raise F.FlowError(str(exc))


def _windows(service) -> dict:
    """``{"pool|member": window}`` of the servers SATOM keeps out right now."""
    from . import backend_window as bw
    return {"|".join(bw._parts(w)[:2]): w for w in bw.open_ones([service.appliance.id])
            if w.service == service.name}


def summary(service, row, ans=None) -> dict:
    """One line of the list. No device is asked."""
    from . import service_status as SS
    ans = SS.answer(service) if ans is None else ans
    certs = SS.certificates(service, row)
    up, total = SS.count(ans)
    out = {"key": service.key, "name": service.name, "mine": service.mine,
           "address": re.sub(r"/\d+", "", row.get("service_ip", "")), "app_id": SS.appid_of(service),
           "servers_up": up, "servers_total": total, "checked": _z(ans.get("at")),
           "certificates": certs}
    out.update(SS.verdict(service, ans, certs))
    return out


def my_services(user, search: str = "", scope: str = "mine") -> dict:
    from . import service_status as SS
    staff = SO.is_staff(user)
    found = SO.services_for(user) if scope == "all" and staff else SO.owned_services(user)
    if search:
        found = [s for s in found if search.lower() in s.name.lower()]
    shown = found[:MAX_SERVICES]
    rows, out = SS.cached_many(shown), []
    for s in shown:
        line = summary(s, rows.get(s.key, {}))
        if staff:
            line["device"] = s.appliance.name
        out.append(line)
    order = {"bad": 0, "warn": 1, "unknown": 2, "ok": 3}
    out.sort(key=lambda x: (order[x["light"]], x["name"].lower()))
    return {"services": out, "total": len(found), "staff": staff}


def health(service, refresh: bool, staff: bool) -> dict:
    from . import service_status as SS
    row = SS.cached(service)
    ans = SS.answer(service, refresh=refresh)
    out = summary(service, row, ans)
    windows, words = _windows(service), {"up": "Answers", "down": "Does not answer",
                                         "unknown": "In service, without a health check"}
    out["servers"] = []
    for m in ans.get("members") or []:
        key = "%s|%s" % (m["pool"], m["member"])
        win = windows.get(key)
        off = m["status"] != "enable"
        out["servers"].append({
            "key": key, "address": m["address"], "state": "out" if off else m["health"],
            "text": ("Out until %s UTC" % win.ends_at.strftime("%Y-%m-%d %H:%M") if win else
                     "Out of service") if off else words[m["health"]],
            "until": _z(win.ends_at) if win else ""})
    # "HTTPS:443" is the name of the service on the device and its port
    out["ports"] = ", ".join("%s (%s)" % (p, n) if n else p for n, _c, p in (
        x.rpartition(":") for x in (row.get("http"), row.get("https")) if x))
    out["names"] = SS.check_names(SS.names_of(service, row, out["certificates"]),
                                  row.get("service_ip"))
    if staff:
        out["device"] = service.appliance.name
    return out


def dns_search(user, entry: str) -> dict:
    from . import dns_tool
    from . import service_status as SS
    entry = dns_tool.clean_entry(entry).rstrip(".").lower()
    if not dns_tool.valid_dig_name(entry):
        raise F.FlowError("Type a DNS name, for example www.example.com, or an address.")
    ip = dns_tool.norm_ip(entry)
    ips, mine = {ip} if ip else set(), SO.owned_services(user)
    if not ip:
        servers = [s for s in dns_tool.dns_servers() if s.get("enabled", True)]
        got = dns_tool.lookup_many([entry], servers)
        ips = {a for vals in got.values() for a in dns_tool.answer_ips(vals)}
    rows, hits = SS.cached_many(mine), []
    for s in mine:
        vips = {dns_tool.norm_ip(v) for v in str(rows.get(s.key, {}).get("service_ip", "")).split(",")}
        if ips & (vips - {""}):
            hits.append({"key": s.key, "name": s.name})
    return {"entry": entry, "services": hits,
            "message": "%s leads to %s." % (entry, ", ".join(h["name"] for h in hits)) if hits else
            "%s does not lead to one of your services." % entry}


def _question(node, ctx) -> dict:
    from . import service_blocks as SB
    return SB.question(**{k: _s(node, ctx, k) for k in ("url", "client", "when", "reference")})


def _maintenance(node, ctx, service) -> dict:
    from . import backend_window as bw
    from . import monitor_window as mw
    from . import service_status as SS
    user, key = ctx.user_obj, _s(node, ctx, "server")
    if not service.mine and not user.can("config_write"):
        return {"ok": False, "message": "You may look at this service, but not change it."}
    if _s(node, ctx, "operation", "start") == "end":
        win = _windows(service).get(key)
        if win is None:
            return {"ok": False, "message": "SATOM is not keeping this server out."}
        ok, _note = mw.end(win, by=user.username)      # the note names the device
        SS.store(service)
        return {"ok": ok, "message": ENDED.get(win.state, (
            "The device did not take the change yet. SATOM keeps trying and told the WAF team."))}
    if service.appliance.maintenance:
        return {"ok": False, "message": "The device is in maintenance. Try again later."}
    try:
        now = SS.ask(service)           # what is true now, not what is stored
    except Exception:  # noqa: BLE001 -- the reason is the device's, not the owner's
        return {"ok": False, "message": "The device did not answer. Nothing was changed."}
    own = {s.name for s in SO.services_for(user) if s.appliance.id == service.appliance.id}
    others = [n for n in SS.shared_with(service, now["members"]) if n not in own]
    try:
        win = bw.start(service, key, _s(node, ctx, "minutes"), _s(node, ctx, "reason"), user=user,
                       members=now["members"], shared_with=others)
    except mw.MonitorError as exc:
        return {"ok": False, "message": str(exc)}
    SS.store(service)
    return {"ok": True, "until": _z(win.ends_at),
            "message": "The server is out. SATOM puts it back at %s UTC." %
                       win.ends_at.strftime("%H:%M")}


def _shift(node, ctx, kind) -> dict:
    from . import traffic_shift as TS
    user = ctx.user_obj
    if user is None or not user.can("config_write"):
        raise F.FlowError("Moving traffic needs the permission to change configurations (config_write).")
    what, ids = _s(node, ctx, "operation"), [a.id for a in SO.devices()]
    try:
        if what == "list":
            return {"shifts": TS.listed(ids)}
        if kind == "traffic_shift" and what != "start":
            raw = _s(node, ctx, "shift")
            win = TS.open_ones(ids).filter_by(id=int(raw) if raw.isdigit() else -1).first()
            if win is None:
                return {"ok": False, "message": "This shift is not running any more."}
            said = TS.act(win, what, user=user)
            return {"ok": True, "message": said, "shift": TS.public(win)}
        service = _owned(ctx, node)
        if what == "pools":
            return {"ok": True, "pools": TS.pools(service)}
        args = (service, _s(node, ctx, "pool"), _s(node, ctx, "new").split(), _s(node, ctx, "steps"),
                _s(node, ctx, "minutes"))
        if what == "plan":
            return {"ok": True, "plan": TS.plan(*args)}
        win = TS.start(*args, _s(node, ctx, "reason"), user=user, seen=_s(node, ctx, "seen"),
                       shared_ok=_s(node, ctx, "shared_ok") == "yes")
        return {"ok": True, "message": "Started. SATOM watches the service and goes on by itself.",
                "shift": TS.public(win)}
    except TS.ShiftError as exc:
        return {"ok": False, "message": str(exc)}


def rehearse(node: dict, ctx) -> tuple:
    kind = node.get("kind")
    from . import studio_dns as DNS
    if kind == "traffic_shift":
        text = "Would %s the traffic shift" % _s(node, ctx, "operation", "start")
        return "ok", {"ok": True, "rehearsal": True, "message": text}, "rehearsal: " + text.lower()
    if kind in ("exception_request", "backend_maintenance", "certificate_renewal"):
        with DNS.as_operator(ctx):
            name = _owned(ctx, node).name
    else:
        name = _s(node, ctx, "name")
    what = {"exception_request": "ask the WAF team for an exception for %s",
            "backend_maintenance": "change one server of %s and check it on the device",
            "service_request": "ask the WAF team for the new service %s",
            "certificate_renewal": "ask the WAF team to renew a certificate of %s"}[kind] % name
    return "ok", {"ok": True, "rehearsal": True, "message": "Would " + what}, "rehearsal: would " + what


def run(node: dict, ctx) -> tuple:
    from . import studio_dns as DNS
    with DNS.as_operator(ctx):
        value = _run(node, ctx, node.get("kind"))
    return "ok", value, str(value.get("message") or value.get("text") or "")


def _run(node, ctx, kind) -> dict:
    from . import service_blocks as SB
    from . import service_report, service_requests as SR
    user = ctx.user_obj
    if kind == "my_services":
        got = my_services(user, _s(node, ctx, "search"), _s(node, ctx, "scope", "mine"))
        return dict(got, text="%d service(s)" % got["total"])
    if kind == "service_dns_search":
        return dns_search(user, _s(node, ctx, "entry"))
    if kind == "my_requests":
        return {"requests": SR.of_person(user, _s(node, ctx, "kind"))}
    if kind == "service_request":
        form = {k: _s(node, ctx, k) for k in ("name", "servers", "port", "certificate", "contact",
                                              "date", "reason", "email")}
        return _asked(lambda: SR.ask_service(user, form))
    if kind in ("traffic_shift_look", "traffic_shift"):
        return _shift(node, ctx, kind)
    service = _owned(ctx, node)
    if kind == "service_health":
        return health(service, _s(node, ctx, "refresh") in ("yes", "true", "True", "1"),
                      SO.is_staff(user))
    if kind == "why_blocked":
        try:
            q = _question(node, ctx)
            ev, _source, notes = SB.find(service, q)
        except SB.BlockError as exc:
            return {"found": False, "ok": False, "message": str(exc)}
        if ev is None:
            return {"found": False, "ok": not notes, "message": SB.not_found(service, notes)}
        got = SB.explain(ev, q)
        return dict(got, found=True, ok=True, message=got["protection"])
    if kind == "exception_request":
        return _asked(lambda: SR.ask_exception(user, service, _question(node, ctx),
                                               _s(node, ctx, "reason"), _s(node, ctx, "email")))
    if kind == "certificate_renewal":
        return _asked(lambda: SR.ask_certificate(user, service, _s(node, ctx, "certificate"),
                                                 _s(node, ctx, "email")))
    if kind == "backend_maintenance":
        return _maintenance(node, ctx, service)
    if kind == "service_report":
        try:
            return service_report.collect(service, service_report.month_of(_s(node, ctx, "month")))
        except ValueError as exc:
            raise F.FlowError(str(exc))
    raise F.FlowError("unknown step %r" % kind)


def _asked(send) -> dict:
    from . import service_requests as SR
    try:
        row = send()
    except ValueError as exc:            # RequestError, BlockError
        return {"ok": False, "message": str(exc)}
    return dict(SR.public(row), ok=True, message="Sent. The WAF team was told.")
