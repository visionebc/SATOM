"""Plugin Studio > Apps -- the Audits steps.

Nine audits and an export as steps, each an ADAPTER over the module that does the work; the
apps are plugins (folder "Audits" of the internal generator):

* ``url_check``, ``dns_orphans``      -- :mod:`url_check`;
* ``fac_group_audit``, ``fac_token_audit`` -- :mod:`fac_audit`;
* ``access_review``                   -- :mod:`access_review`;
* ``fgt_path``, ``fgt_rule_cleanup``  -- :mod:`fgt_rules`;
* ``tls_old``                         -- :mod:`tls_old`;
* ``fortinet_ticket``                 -- :mod:`fortinet_ticket`;
* ``fleet_export``                    -- :mod:`fleet_export` (a text file with chosen columns).

They read: nothing here writes to a device. What they keep is in the data store
the step names, and only a scheduled run keeps the last state and sends an alarm
(:mod:`audit_state`). Every step answers for a person -- the one who runs the app,
or the owner of the automation -- with that person's permission
(:data:`PERMISSION`) and devices: in the ADOM of the run, on a schedule in every
ADOM of the owner.
"""
from __future__ import annotations

import contextlib
import hashlib
from datetime import date, datetime, timedelta

from . import audit_state as AS
from . import studio_flow as F
from .studio_troubleshoot import _appliance, _int, _s, _truthy, fit

GROUP = "satom"
KIND_KEYS = ("url_check", "dns_orphans", "fac_group_audit", "fac_token_audit", "access_review",
             "fgt_path", "fgt_rule_cleanup", "tls_old", "fortinet_ticket", "fleet_export")
#: None: a rehearsal reads like a real run and keeps nothing (each step checks).
WRITE_KINDS: tuple = ()
DEVICE_KINDS: tuple = ()
DEFAULT_SAVE_AS = {k: "audit" for k in KIND_KEYS} | {"fleet_export": "export"}
#: What the pages that show the same data ask.
PERMISSION = {"url_check": "view", "dns_orphans": "network.view",
              "fac_group_audit": "registry.view", "fac_token_audit": "registry.view",
              "access_review": "view", "fgt_path": "network.view",
              "fgt_rule_cleanup": "network.view", "tls_old": "view",
              "fortinet_ticket": "config_write", "fleet_export": "view"}
#: Signing the changes of a group.
ACK_PERMISSION = "config_write"

SOURCES = (("published_urls", "Published addresses (URL check)"),
           ("fortigate", "FortiGate appliances"),
           ("fortiauthenticator", "FortiAuthenticator appliances"),
           ("fac_groups", "FortiAuthenticator user groups (local cache)"),
           ("review_groups", "Groups for an access review (FortiAuthenticator and SATOM)"),
           ("satom_users", "SATOM users (active)"),
           ("open_incidents", "Open incidents"),
           ("export_columns", "Columns for a text file (devices, services, servers, certificates)"))


# --------------------------------------------------------------------------- #
#  the step kinds                                                              #
# --------------------------------------------------------------------------- #
def kinds(ch: dict | None = None) -> list:
    P, K = F.Param, F.Kind
    stores = tuple((ch or {}).get("stores", ()))

    def store(what="what was wrong at the last scheduled check", required=False):
        return P("store", "Data store", "select", required, stores,
                 help="Where the app keeps %s." % what)

    def device(what):
        return P("appliance", "Appliance (id)", required=True,
                 help="A %s, e.g. {{ form.appliance }}." % what)
    return [
        K("url_check", "URL check", GROUP,
          "Ask the published addresses SATOM knows (server policies, virtual servers, "
          "certificates, SPO Regex, service checks, bookmarks): do they answer, where do they "
          "redirect, is the certificate good, does DNS lead to the right address. Saves verdict, "
          "rows, new, skipped. Needs the view permission.",
          [P("urls", "Addresses", "textarea", help="One per line; empty = all of them."),
           P("filter", "Only those with", help="Words of the address, the service or the source."),
           store(), F._save_as("audit")]),
        K("dns_orphans", "DNS names without a service", GROUP,
          "Names that lead to an address no device has any more, and services no name leads to. "
          "Reads the DNS backends and asks the resolvers. Saves verdict, orphans, nameless, "
          "notes. Needs network.view.",
          [store("the addresses it has seen and the last result", True), F._save_as("audit")]),
        K("fac_group_audit", "FortiAuthenticator: audit a group", GROUP,
          "check: who is in the group now, with which second factor, and what changed since the "
          "last stored day (a scheduled run stores the day and sends the alarm). report: the "
          "stored days and changes of a period. acknowledge: sign the changes. Needs "
          "registry.view; acknowledge also config_write.",
          [P("operation", "Operation", default="check", help="check, report or acknowledge"),
           P("groups", "Groups", "textarea", True,
             help="'<appliance id>|<group name>', one per line, e.g. {{ form.groups }}."),
           P("since", "From", help="YYYY-MM-DD; empty = 30 days ago."),
           P("until", "Until", help="YYYY-MM-DD; empty = today."),
           P("change", "Change (id)", help="acknowledge: one change; empty = all open ones."),
           P("note", "Note", help="acknowledge: what was checked."),
           store("the days and the changes", True), F._save_as("audit")]),
        K("fac_token_audit", "FortiAuthenticator: tokens and accounts", GROUP,
          "Tokens nobody uses, users without a second factor, accounts not used or switched "
          "off, tokens in error or pending. Saves verdict, rows, new, notes. Needs "
          "registry.view.",
          [device("FortiAuthenticator"),
           P("days", "Not used for (days)", default="90"), store(), F._save_as("audit")]),
        K("access_review", "Access review", GROUP,
          "A review of the members of one group by a responsible person: overview, start, open, "
          "decide, sign, remind. SATOM removes nobody. Starting needs user_manage (and "
          "registry.view for a FortiAuthenticator group); only the responsible person or a "
          "holder of user_manage answers and signs.",
          [P("operation", "Operation", default="overview",
             help="overview, start, open, decide, sign or remind"),
           P("group", "Group", help="start: fac|<appliance id>|<name> or satom|<id>."),
           P("responsible", "Responsible person", help="start: a SATOM user name."),
           P("days", "Days to answer", default="14"),
           P("review", "Review", help="open, decide, sign: its id, e.g. AR-20270101-1."),
           P("answers", "Answers (JSON)", "json",
             help='decide: [{"member": "x", "answer": "stays", "reason": "...", "date": ""}]'),
           P("statement", "Statement", "textarea", help="sign: a sentence for the report."),
           store("the reviews", True), F._save_as("audit")]),
        K("fgt_path", "FortiGate: is it open?", GROUP,
          "Which policy allows or blocks a connection: the FortiGate's own policy lookup and, "
          "beside it, SATOM's reading policy by policy. Saves verdict, answer, steps, notes. "
          "Needs network.view.",
          [device("FortiGate"),
           P("source", "Source address", required=True),
           P("destination", "Destination address", required=True),
           P("protocol", "Protocol", default="tcp", help="tcp, udp, sctp or icmp"),
           P("port", "Port", default="443", help="For icmp the type (8 = ping)."),
           P("interface", "Incoming interface", help="Empty: from the route to the source."),
           F._save_as("audit")]),
        K("fgt_rule_cleanup", "FortiGate: policies to clean up", GROUP,
          "Policies not used, repeated, never reached, open to everything, without a log or a "
          "comment, with an ended schedule or switched off, each with the reason. Changes "
          "nothing. Saves verdict, rows, new, notes. Needs network.view.",
          [device("FortiGate"), P("days", "Not used for (days)", default="90"), store(),
           F._save_as("audit")]),
        K("tls_old", "Services with old TLS", GROUP,
          "FortiWeb and FortiADC services that accept SSL 3.0, TLS 1.0, TLS 1.1 or weak "
          "ciphers: by their setting, and, when asked, by trying it at the address. Saves "
          "verdict, rows, new. Needs the view permission.",
          [P("measure", "Try it at the address", default="yes", help="yes / no"),
           P("filter", "Only those with", help="Words of the device or the service."),
           store(), F._save_as("audit")]),
        K("fortinet_ticket", "Fortinet ticket package", GROUP,
          "One ZIP for a support ticket: device identity, diagnostic battery (read-only SSH), "
          "logs, last changes and the ticket text, secrets masked. Nothing is sent. With a "
          "ticket number and an incident, the number is written on the incident. Needs "
          "config_write.",
          [device("device that fails"),
           P("title", "Short title", required=True), P("problem", "What fails", "textarea", True),
           P("since", "Since when"), P("impact", "Impact"), P("tried", "Already tried"),
           P("hide", "Also hide", help="addresses, host names, user names, e-mail addresses: one per line."),
           P("minutes", "Logs of the last (minutes)", default="60"),
           P("days", "Changes of the last (days)", default="7"),
           P("query", "Only log lines with"),
           P("incident", "Incident (id)"), P("ticket_no", "Ticket number",
                                             help="Given: only written on the incident."),
           F._save_as("audit")]),
        K("fleet_export", "Text file from the fleet", GROUP,
          "The columns you choose, of the devices you choose, as a text file. Device columns only: "
          "one line per device; with service, server or certificate columns one line for each. "
          "Reads SATOM's copy, never a device. Saves text, rows, count, date and verdict. Needs "
          "the view permission.",
          [P("appliances", "Devices", "textarea",
             help="Their ids, one per line, e.g. {{ form.appliances }}; empty = every FortiWeb and "
                  "FortiADC of the person who runs it."),
           P("columns", "Columns", "textarea", True, help="One per line, e.g. {{ form.columns }}."),
           P("format", "Format", default="csv",
             help="csv, semicolon, tab or columns (aligned with spaces)"),
           P("header", "First line with the names", default="yes", help="yes / no"),
           P("filter", "Only lines with", help="Words of the line."), F._save_as("export")]),
    ]


# --------------------------------------------------------------------------- #
#  who runs it                                                                 #
# --------------------------------------------------------------------------- #
def _can(ctx, perm: str) -> bool:
    u = ctx.user_obj
    return bool(u is not None and getattr(u, "can", None) and u.can(perm))


def _need(ctx, perm: str) -> None:
    if not _can(ctx, perm):
        raise F.FlowError("this needs the %s permission; the user running the app does not "
                          "hold it" % perm)


@contextlib.contextmanager
def _person(ctx):
    """The run's person: in the run's ADOM, or on a schedule in all of theirs."""
    from . import studio_dns as DNS
    if ctx.user_obj is None:
        raise F.FlowError("this step answers for a person; the run has none")
    with DNS.as_user(ctx.user_obj, "" if ctx.unattended else DNS.run_product(ctx)):
        yield


def _audit(action: str, target: str, **extra) -> None:
    from .audit import log_action
    log_action(action, target=target, extra=dict(extra, via="plugin studio"))


def _lines(text) -> list[str]:
    if isinstance(text, (list, tuple)):
        return [str(x).strip() for x in text if str(x).strip()]
    return [x.strip() for x in str(text or "").splitlines() if x.strip()]


def _n(count: int, word: str) -> str:
    if count == 1:
        return "1 " + word
    return "%d %s" % (count, word[:-1] + "ies" if word.endswith("y") else word + (
        "es" if word.endswith("s") else "s"))


def _settle(node, ctx, scope, states, title) -> dict:
    slug = F._p(node, "store", "")
    if not slug:
        return {"new": [], "fixed": [], "note": "", "since": {}}
    return AS.settle(ctx, slug, scope, states, title)


def _new_rows(diff: dict) -> list[dict]:
    return [{"What": n["key"], "Why": n["say"]} for n in diff["new"]]


def _client(a):
    from ..clients import client_for
    return client_for(a)


# --------------------------------------------------------------------------- #
#  lists for the forms                                                         #
# --------------------------------------------------------------------------- #
def source_options(source: str) -> list[dict]:
    """``[{value, label}]``: what the person filling the form may see. Local copy
    only, never a device."""
    from flask import has_request_context
    from flask_login import current_user
    from ..models import Appliance, User, visible_appliances
    # No request = an automation's inputs are being checked: the step asks its
    # owner's permission and devices again when it runs.
    user = current_user if has_request_context() else None

    def can(perm):
        return user is None or user.can(perm)
    if source == "published_urls":
        from . import url_check
        return [{"value": e["url"], "label": "%s  (%s)" % (
            e["url"], ", ".join(e["services"]) or ", ".join(e["sources"]))}
            for e in url_check.inventory(user=user)["urls"]]
    if source in ("fortigate", "fortiauthenticator"):
        return [{"value": str(a.id), "label": "%s (%s)" % (a.name, a.host)}
                for a in visible_appliances().filter(Appliance.kind == source).order_by(
                    Appliance.name).all()]
    if source in ("fac_groups", "review_groups"):
        pre = "fac|" if source == "review_groups" else ""
        out = [{"value": "%s%d|%s" % (pre, a.id, name), "label": "%s: %s" % (a.name, name)}
               for a, name in _cached_groups()] if can("registry.view") else []
        if source == "review_groups" and can("user_manage"):
            from ..models_studio import UserGroup
            out += [{"value": "satom|%d" % g.id, "label": "SATOM: %s" % g.name}
                    for g in UserGroup.query.order_by(UserGroup.name).all()]
        return out
    if source == "satom_users":
        return [{"value": u.username, "label": u.username} for u in User.query.order_by(
            User.username).all() if u.is_active] if can("user_manage") else []
    if source == "export_columns":
        from . import fleet_export
        return [{"value": k, "label": v} for k, v in fleet_export.columns(
            fleet_export.devices()).items()]
    if source == "open_incidents":
        from . import incidents
        from ..models_incidents import OpIncident
        return [{"value": str(i.id), "label": "%s %s" % (i.ref, i.title)}
                for i in incidents.visible_query().filter(
                    OpIncident.status.in_(OpIncident.OPEN_STATUSES)).order_by(OpIncident.id.desc()).limit(200)]
    return []


def _cached_groups() -> list:
    from ..models import Appliance, visible_appliances
    from . import url_check
    boxes = {a.id: a for a in visible_appliances().filter(
        Appliance.kind == "fortiauthenticator").all()}
    got = {(o.appliance_id, str((o.payload or {}).get("name") or ""))
           for o in url_check._cached(set(boxes), ("auth_user_groups",))}
    return sorted(((boxes[i], n) for i, n in got if n), key=lambda x: (x[0].name, x[1].lower()))


# --------------------------------------------------------------------------- #
#  addresses and names                                                         #
# --------------------------------------------------------------------------- #
def _url_check(node, ctx) -> dict:
    from . import url_check as U
    svcs = U.services()
    inv = U.inventory(svcs, ctx.user_obj)
    picked, text = _lines(F.render(F._p(node, "urls"), ctx.scope())), _s(node, ctx, "filter")
    entries = U.choose(inv["urls"], picked, text)
    if not entries:
        raise F.FlowError("no published address %s" % (
            "matches" if picked or text else "is known: SATOM's copy of the devices has no "
                                             "service that is switched on"))
    cut, entries = max(0, len(entries) - U.MAX_URLS), entries[:U.MAX_URLS]
    got = U.check_all(entries, svcs, report=lambda t: F.report(ctx, t))
    rows = got["rows"]
    count = {v: sum(1 for r in rows if r["Verdict"] == v) for v in U.ORDER}
    # each choice of addresses has its own last state
    what = hashlib.sha256(repr((sorted(picked), text)).encode()).hexdigest()[:16]
    diff = _settle(node, ctx, "url|" + what, [
        {"key": r["Address"], "state": U.STATE[r["Verdict"]], "say": r["What SATOM saw"]}
        for r in rows], "Published addresses that are wrong")
    if count[U.WRONG]:
        verdict = "%d of %s: wrong" % (count[U.WRONG], _n(len(rows), "address"))
    elif count[U.SKIPPED] == len(rows):
        verdict = "Nothing could be tested (%s)" % _n(len(rows), "address")
    else:
        verdict = "Nothing is wrong (%s tested)" % _n(len(rows) - count[U.SKIPPED], "address")
    if count[U.CHECK]:
        verdict += "; %d to look at" % count[U.CHECK]
    if count[U.SKIPPED]:
        verdict += "; %d not tested" % count[U.SKIPPED]
    notes = [diff["note"]] if diff["note"] else []
    if got["left"]:
        notes.append("The time of a run was not enough for %d addresses: choose fewer, or use "
                     "the filter and two automations." % got["left"])
    silent = sum(1 for r in rows if "timed out" in r["What SATOM saw"])
    if silent:
        notes.append("%s gave no answer at all. The question is asked from the SATOM server: the "
                     "service is down, or the network does not let SATOM get there."
                     % _n(silent, "address"))
    if cut:
        notes.append("One run tests at most %d addresses; %d were left out." % (U.MAX_URLS, cut))
    _audit("audit.url_check", "%d address(es)" % len(rows), **{
        "wrong": count[U.WRONG], "not_tested": count[U.SKIPPED]})
    return {"verdict": verdict + ".", "rows": rows, "notes": notes, "new": _new_rows(diff),
            "skipped": inv["skipped"] if not picked and not text else []}


def _dns_orphans(node, ctx) -> dict:
    from . import studio_store as SS, url_check as U
    slug = F._p(node, "store")
    st = AS.store(slug)
    svcs = U.services()
    now_vips = {v: "%s: %s" % (s["device"], s["name"]) for s in svcs for v in s["vips"]}
    before = {k: {"service": o["say"], "last_seen": o["checked"][:10]}
              for k, o in AS.saved_states(st, "addresses").items() if k not in now_vips}
    F.report(ctx, "reading the DNS backends")
    records, problems, asked = U.backend_records()
    known = {n: src for s in svcs for n, src in s["names"].items() if not n.startswith("*.")}
    known.update({n: src for n, src in U.certificate_names().items() if n not in known})
    F.report(ctx, "asking the resolvers about %d names" % len(known))
    answers = U.resolve_names(list(known) + list(now_vips) + list(before))
    notes = list(problems)
    ptr: dict = {}
    if answers is None:
        notes.append("No DNS resolver is set (Administrator > Objects > DNS Resolvers): only the "
                     "records of the DNS backends were looked at.")
        answers = {}
    else:
        ptr = _reverse(list(now_vips) + list(before))
    if not asked:
        notes.insert(0, "No DNS backend with zones is set (Settings > DNS Records), so SATOM "
                        "cannot list the records of your DNS. It could only check the %d names "
                        "it knows from services and certificates, and the reverse names of %d "
                        "addresses. A name SATOM has never seen is not found." % (
                            len(known), len(now_vips) + len(before)))
    records += [{"name": n, "ip": ip, "where": known[n]} for n in known
                for ip in answers.get(n) or ()]
    records += [{"name": n, "ip": ip, "where": "reverse DNS"} for ip, n in ptr.items()
                if ip in before]
    seen, unique = set(), []
    for r in records:
        if (r["name"], r["ip"]) not in seen:
            seen.add((r["name"], r["ip"]))
            unique.append(r)
    rows, elsewhere = U.orphans(unique, now_vips, before)
    alone = U.nameless(svcs, answers, ptr)
    if elsewhere:
        notes.append("%s to other networks, where SATOM manages no service: not listed."
                     % ("1 name leads" if elsewhere == 1 else "%d names lead" % elsewhere))
    diff = AS.settle(ctx, slug, "names", [
        {"key": "%s > %s" % (r["Name"], r["Points to"]), "state": "wrong", "say": r["Why"]}
        for r in rows if r["Verdict"] == "Orphan"], "DNS names without a service")
    notes.append(diff["note"])
    if ctx.armed and now_vips:      # the memory: an address that goes is known next time
        SS.upsert_many(st, [{"scope": "addresses", "key": v, "state": "ok", "say": s,
                             "checked": AS.now_text()} for v, s in now_vips.items()],
                       ["scope", "key"], ctx.user)
    sure = sum(1 for r in rows if r["Verdict"] == "Orphan")
    _audit("audit.dns_orphans", "%d name(s)" % len(unique), orphans=sure, nameless=len(alone))
    return {"verdict": "DNS names that lead to an address no device has any more: %d. To look at: "
                       "%d. Services without a name: %d." % (sure, len(rows) - sure, len(alone)),
            "orphans": rows, "nameless": alone, "notes": notes, "new": _new_rows(diff)}


def _reverse(ips: list) -> dict:
    """``{address: its reverse DNS name}`` of the addresses that have one."""
    from . import dns_tool
    from .studio_dns import ptr_name
    servers = [s for s in dns_tool.dns_servers() if s.get("enabled", True)]
    found = dns_tool.lookup_many(ips, servers)
    out = {}
    for ip in ips:
        name = ptr_name({s["name"]: found.get((ip, s["name"]), []) for s in servers})
        if name:
            out[ip] = name
    return out


# --------------------------------------------------------------------------- #
#  FortiAuthenticator                                                          #
# --------------------------------------------------------------------------- #
FAC_NOTE = ("This FortiAuthenticator does not give the last sign-in of a user, so \"never signed "
            "in\" cannot be checked. The only trace is the last use of a FortiToken.")


def _fac_notes(data: dict) -> list[str]:
    notes = [FAC_NOTE] + ["Not complete: %s." % p for p in data["problems"]]
    if data["inactivity"]:
        notes.append("The FortiAuthenticator itself locks accounts after %s days without use."
                     % data["inactivity"])
    return notes


def _pairs(node, ctx) -> list:
    """``[(appliance, group name)]`` of ``<id>|<name>`` lines, all visible."""
    out = []
    for line in _lines(F.render(F._p(node, "groups"), ctx.scope())):
        aid, _, name = line.partition("|")
        if not name:
            raise F.FlowError("%r is not '<appliance id>|<group>'" % line)
        out.append((_appliance(aid, ("fortiauthenticator",), "this audit"), name))
    if not out:
        raise F.FlowError("choose at least one group")
    return out


def _day(raw, default: date) -> str:
    try:
        return date.fromisoformat(str(raw or "").strip() or default.isoformat()).isoformat()
    except ValueError:
        raise F.FlowError("the date %r is not YYYY-MM-DD" % raw) from None


def _fac_group(node, ctx) -> dict:
    from . import fac_audit as FA
    op = _s(node, ctx, "operation", "check") or "check"
    st = AS.store(F._p(node, "store"))
    pairs = _pairs(node, ctx)
    today = datetime.utcnow().date()
    since = _day(_s(node, ctx, "since"), today - timedelta(days=30))
    until = _day(_s(node, ctx, "until"), today)
    members, changed, found_n, stored, notes, compared = [], [], 0, [], [], False
    if op == "acknowledge":
        _need(ctx, ACK_PERMISSION)
        note, one = _s(node, ctx, "note"), _int(_s(node, ctx, "change"))
        if not note:
            raise F.FlowError("write what was checked: the report shows it")
        n = sum(FA.acknowledge(st, a.id, g, [one] if one else [], note, ctx.user)
                for a, g in pairs) if ctx.armed else 0
        if not n and ctx.armed:
            raise F.FlowError("there is no open change to sign")
        _audit("audit.fac_ack", ", ".join(g for _a, g in pairs), signed=n, note=note[:200])
        notes.append("%d change(s) signed by %s." % (n, ctx.user))
        op = "report"
    if op not in ("check", "report"):
        raise F.FlowError("operation %r: check, report or acknowledge" % op)
    data: dict = {}
    for a, g in pairs:
        many = {"Group": g} if len(pairs) > 1 else {}
        if op == "check":
            if a.id not in data:
                F.report(ctx, "reading %s" % a.name)
                data[a.id] = FA.read(_client(a))
                notes += [n for n in _fac_notes(data[a.id]) if n not in notes]
            people = FA.group(data[a.id], g)
            last, before = FA.last_day(st, a.id, g)
            diff = FA.changes(before, {p["user"]: FA.notable(p) for p in people}) if last else []
            bad = [p for p in people if p["problems"]]
            compared = compared or bool(last)
            found_n += len(bad)
            members += [dict(many, **r) for r in FA.rows(people)]
            changed += [dict(many, **{"Member": c["user"], "Change": c["what"],
                                      "Since the check of": last}) for c in diff]
            if ctx.unattended and ctx.armed:
                said = ""
                title = "Group %s on %s" % (g, a.name)
                if diff:
                    said = AS.alarm(ctx, title, [{"key": c["user"], "say": c["what"]}
                                                 for c in diff])
                elif not last and bad:
                    said = AS.alarm(ctx, title, [
                        {"key": p["user"], "say": ", ".join(p["problems"])} for p in bad],
                        first=True)
                FA.keep_changes(st, a.id, a.name, g, diff, ctx.user)
                FA.keep_day(st, a.id, a.name, g, people, ctx.user)
                notes.append("%s: this day was stored. %s" % (g, said or "Nothing new to tell."))
            elif not last:
                notes.append("%s: no scheduled check has stored a day yet, so there is nothing "
                             "to compare with. Switch on the automation of this app." % g)
            _audit("audit.fac_group", "%s: %s" % (a.name, g), members=len(people),
                   findings=len(bad), changes=len(diff))
        else:
            last, then = FA.last_day(st, a.id, g, until)
            if last:
                stored.append("%s on %s" % (g, last))
            found_n += sum(1 for p in then.values() if p and p != [FA.NO_DETAILS])
            members += [dict(many, **{"Member": u, "Findings": ", ".join(p) or "none",
                                      "Seen on": last}) for u, p in sorted(then.items())]
            changed += [dict(many, **r, _group="%d|%s" % (a.id, g))
                        for r in FA.change_rows(st, a.id, g, since, until)]
    if op == "report":
        open_n = sum(1 for r in changed if r.get("_open"))
        verdict = ("%s, %d with a finding (%s); %s from %s to %s, %d not signed yet." % (
            _n(len(members), "member"), found_n, "; ".join(stored), _n(len(changed), "change"),
            since, until, open_n)) if stored else \
            "No scheduled check has stored this group up to %s: there is nothing to report." % until
    else:
        verdict = "%s, %d with a finding; %s." % (
            _n(len(members), "member"), found_n, "%s since the last check" % _n(
                len(changed), "change") if changed else "no change since the last check"
            if compared else "nothing to compare with yet")
    return {"operation": op, "verdict": verdict, "members": members, "changes": changed,
            "notes": notes, "groups": ", ".join("%s (%s)" % (g, a.name) for a, g in pairs),
            "since": since, "until": until}


def _fac_token(node, ctx) -> dict:
    from . import fac_audit as FA
    a = _appliance(_s(node, ctx, "appliance"), ("fortiauthenticator",), "this audit")
    days = max(1, _int(_s(node, ctx, "days"), 90))
    data = FA.read(_client(a))
    found = FA.token_findings(data, stale_days=days)
    diff = _settle(node, ctx, "tokens|%d" % a.id, [
        {"key": f["key"], "state": "wrong", "say": f["why"]} for f in found],
        "Tokens and accounts on %s" % a.name)
    notes = _fac_notes(data)
    known = set(data["users"])
    hidden = sorted({u for m in data["members"].values() for u in m} - known, key=str.lower)
    if hidden:
        notes.append("%d group member(s) are not in the user list this FortiAuthenticator gives "
                     "(administrator accounts, for example), so nothing can be said about them: "
                     "%s." % (len(hidden), ", ".join(hidden[:20])))
    lic = data["licence"]
    if lic:
        notes.append("FortiToken Mobile licences: %s in use of %s." % (
            lic.get("used_ftm", "?"), lic.get("total_ftm", "?")))
    if diff["note"]:
        notes.append(diff["note"])
    count: dict = {}
    for f in found:
        count[f["finding"]] = count.get(f["finding"], 0) + 1
    tokens = "tokens not read" if data["tokens"] is None else _n(len(data["tokens"]), "token")
    _audit("audit.fac_tokens", a.name, users=len(known), findings=len(found))
    return {"verdict": "%s, %s: %s." % (tokens, _n(len(known), "user"), "; ".join(
        "%s: %d" % (k[0].lower() + k[1:], n) for k, n in sorted(count.items())) or
        "nothing to report"), "rows": [
            {"Finding": f["finding"], "Token or user": f["what"], "Why": f["why"],
             "New": "new" if any(n["key"] == f["key"] for n in diff["new"]) else ""}
            for f in found], "notes": notes, "new": _new_rows(diff), "device": a.name}


# --------------------------------------------------------------------------- #
#  access review                                                               #
# --------------------------------------------------------------------------- #
def _review_members(raw: str, ctx) -> tuple[str, str, str, list]:
    """``(kind, group id, name to show, members)`` of ``fac|<id>|<name>`` or
    ``satom|<id>``, read now."""
    kind, _, rest = str(raw or "").partition("|")
    if kind == "fac":
        _need(ctx, "registry.view")
        from . import fac_audit as FA
        aid, _, name = rest.partition("|")
        a = _appliance(aid, ("fortiauthenticator",), "this review")
        people = FA.group(FA.read(_client(a)), name)
        return kind, rest, "%s (%s)" % (name, a.name), [
            {"member": p["user"], "facts": "%s, second factor: %s%s" % (
                p["state"], p["factor"], ", " + p["name"] if p["name"] else "")
                if not p["unknown"] else "account details not given"} for p in people]
    if kind == "satom":
        from ..extensions import db
        from ..models_studio import UserGroup
        g = db.session.get(UserGroup, _int(rest))
        if g is None:
            raise F.FlowError("that SATOM user group does not exist any more")
        return kind, rest, "%s (SATOM)" % g.name, [
            {"member": u.username, "facts": "%s, role %s, last sign-in %s" % (
                "active" if u.is_active else "disabled", u.role,
                u.last_login.strftime("%Y-%m-%d") if u.last_login else "never")}
            for u in g.members]
    raise F.FlowError("choose the group to review")


def _access_review(node, ctx) -> dict:
    from . import access_review as AR
    op = _s(node, ctx, "operation", "overview") or "overview"
    st = AS.store(F._p(node, "store"))
    cid, user, notes = _s(node, ctx, "review"), ctx.user_obj, []
    if op not in ("overview", "start", "open", "decide", "sign", "remind"):
        raise F.FlowError("operation %r is not one of this step" % op)
    if op in ("start", "decide", "sign", "remind") and not ctx.armed:
        return {"operation": op, "verdict": "Simulation: nothing was kept.", "reviews": [],
                "members": [], "goes": [], "notes": [], "review": None}
    if op == "start":
        _need(ctx, AR.MANAGE)
        kind, gid, name, members = _review_members(_s(node, ctx, "group"), ctx)
        c = AR.start(st, kind=kind, group_id=gid, group_name=name, members=members,
                     responsible=_s(node, ctx, "responsible"),
                     days=_int(_s(node, ctx, "days"), 14), by=ctx.user)
        cid = c["campaign"]
        from . import notifications as notify
        notify.push(AR.check_responsible(c["responsible"]).id,
                    "Access review %s: group %s waits for your answers" % (cid, name),
                    body="Say for each of the %d members whether the person stays or goes, and "
                         "sign, before %s." % (len(members), c["due"]), link=_app_link(ctx))
        _audit("audit.access_review.start", cid, group=name, members=len(members),
               responsible=c["responsible"], due=c["due"])
        notes.append("Review %s was started; %s was told." % (cid, c["responsible"]))
    elif op == "decide":
        answers = F._json(node, ctx, "answers", "Answers")
        n = AR.decide(st, cid, answers, user)
        _audit("audit.access_review.answer", cid, answers=[
            {k: a.get(k) for k in ("member", "answer")} for a in answers][:200])
        notes.append("%d answer(s) kept." % n)
    elif op == "sign":
        c = AR.sign(st, cid, _s(node, ctx, "statement"), user)
        _audit("audit.access_review.sign", cid, group=c["group_name"],
               fingerprint=c["fingerprint"])
        notes.append("Review %s is signed. Fingerprint, also in the audit log: %s" % (
            cid, c["fingerprint"]))
    elif op == "remind":
        said = AR.remind(st, ctx.user, link=_app_link(ctx))
        notes += said or ["No review needs a reminder today."]
    out = {"operation": op, "reviews": AR.overview(st, user), "members": [], "goes": [],
           "notes": notes, "review": None, "may_answer": False}
    if not cid:
        # for the form of the app's own page
        out["groups"], out["people"] = (source_options("review_groups"), source_options(
            "satom_users")) if _can(ctx, AR.MANAGE) else ([], [])
        n = sum(1 for r in out["reviews"] if r["Status"] != "signed")
        out["verdict"] = "Open reviews: %d." % n if n else "No review is open."
        return out
    c = AR.campaign(st, cid)
    if not (AR.may_answer(user, c) or c["started_by"] == ctx.user):
        raise F.FlowError("there is no access review %r for you" % cid)
    out["members"] = AR.rows(st, cid)
    out["goes"] = [{"Remove": m["Member"], "From the group": c["group_name"],
                    "From / until": m["From / until"], "Reason": m["Reason"]}
                   for m in out["members"] if m["Answer"] == AR.GOES]
    left = sum(1 for m in out["members"] if m["Answer"] == "open")
    out["may_answer"] = c["status"] == "open" and AR.may_answer(user, c)
    out["review"] = {"Review": cid, "Group": c["group_name"], "Responsible": c["responsible"],
                     "Started": "%s UTC by %s" % (c["started_at"], c["started_by"]),
                     "Due": c["due"], "Status": c["status"],
                     "Signed": "%s UTC by %s" % (c["signed_at"], c["signed_by"])
                     if c["signed_by"] else "not yet", "Statement": c["statement"],
                     "Fingerprint": c["fingerprint"]}
    if c["status"] == "signed" and AR.fingerprint(c, out["members"]) != c["fingerprint"]:
        notes.append("WARNING: the stored answers do not match the fingerprint of the signature: "
                     "somebody changed them afterwards.")
    out["verdict"] = "Review %s of group %s: %s, %d stay, %d go, %d without an answer%s." \
        % (cid, c["group_name"], _n(len(out["members"]), "member"),
           len(out["members"]) - len(out["goes"]) - left, len(out["goes"]), left,
           "; signed by %s" % c["signed_by"] if c["signed_by"] else "")
    return out


def _app_link(ctx) -> str:
    from ..extensions import db
    from ..models_studio import StudioApp, StudioAppRun
    run = db.session.get(StudioAppRun, ctx.run_id) if ctx.run_id else None
    a = db.session.get(StudioApp, run.app_id) if run is not None else None
    return "/apps/%s" % a.slug if a is not None else ""


# --------------------------------------------------------------------------- #
#  FortiGate                                                                   #
# --------------------------------------------------------------------------- #
def _fgt_path(node, ctx) -> dict:
    from . import fgt_rules as R
    a = _appliance(_s(node, ctx, "appliance"), ("fortigate",), "this check")
    q = {k: _s(node, ctx, k) for k in ("source", "destination", "protocol", "interface")}
    port = _int(_s(node, ctx, "port", "443"), -1)
    res = R.path(_client(a), src=q["source"], dst=q["destination"],
                 proto=(q["protocol"] or "tcp").lower(), port=port, src_if=q["interface"])
    _audit("audit.fgt_path", a.name, **dict(q, port=port, verdict=res["verdict"]))
    dev = res["device"]
    return {"verdict": res["text"], "answer": res["verdict"], "steps": res["steps"],
            "notes": res["notes"], "device": a.name, "summary": {
                "FortiGate": a.name, "Incoming interface": res["src_if"] or "not known",
                "Outgoing interface": res["dst_if"] or "not known",
                "The FortiGate says": dev["why"],
                "SATOM reads": res["own"]["why"]}}


def _fgt_cleanup(node, ctx) -> dict:
    from . import fgt_rules as R
    a = _appliance(_s(node, ctx, "appliance"), ("fortigate",), "this audit")
    days = max(1, _int(_s(node, ctx, "days"), 90))
    res = R.cleanup(a, _client(a), days)
    found = res["findings"]
    diff = _settle(node, ctx, "rules|%d" % a.id, [
        {"key": f["key"], "say": "%s%s: %s" % (
            "(%s) " % f["name"] if f["name"] else "", f["finding"], f["why"]),
         "state": "wrong" if f["sure"] else "unknown"} for f in found],
        "Policies to clean up on %s" % a.name)
    rows = [{"Policy": f["policy"], "Name": f["name"], "Finding": f["finding"], "Why": f["why"],
             "Known since": diff["since"].get(f["key"], "")[:10]} for f in found]
    count: dict = {}
    for f in found:
        count[f["finding"]] = count.get(f["finding"], 0) + 1
    notes = res["notes"] + ([diff["note"]] if diff["note"] else [])
    if any(f["finding"] == "Switched off" for f in found):
        notes.append("The FortiGate does not say when a policy was switched off: \"Known since\" "
                     "is the first scheduled check that found it so.")
    notes.append("Not found by this audit: a policy that only several earlier ones cover "
                 "together, and IPv6.")
    _audit("audit.fgt_rules", a.name, policies=res["policies"], findings=len(found))
    return {"verdict": "%s on %s: %s." % (_n(res["policies"], "policy"), a.name, "; ".join(
        "%s: %d" % (k[0].lower() + k[1:], n) for k, n in sorted(count.items())) or
        "nothing to clean up"), "rows": rows, "notes": notes, "new": _new_rows(diff),
        "device": a.name}


# --------------------------------------------------------------------------- #
#  TLS                                                                         #
# --------------------------------------------------------------------------- #
def _tls_old(node, ctx) -> dict:
    from . import tls_old as T, url_check as U
    words = _s(node, ctx, "filter").lower().split()
    live = _truthy(_s(node, ctx, "measure", "yes"))
    svcs = [s for s in U.services() if s["https"] and all(
        w in ("%s: %s" % (s["device"], s["name"])).lower() for w in words)]
    if not svcs:
        raise F.FlowError("no published HTTPS service %s" % ("matches" if words else "is known"))
    rows = T.check(svcs, live=live, report=lambda t: F.report(ctx, t))
    diff = _settle(node, ctx, "tls|%s" % " ".join(words), [
        {"key": r["Service"], "state": r["_state"], "say": r["Why"]} for r in rows],
        "Services that accept old TLS")
    n = {v: sum(1 for r in rows if r["Verdict"] == v) for v in ("Old", "Not known")}
    on = sum(1 for r in rows if r["Verdict"] != "Switched off")
    notes = [diff["note"]] if diff["note"] else []
    notes.append("Only the side of the visitors is checked, not the connection from the device to "
                 "the servers behind it.")
    if not live:
        notes.append("Only the setting was read; nothing was tried at the addresses.")
    _audit("audit.tls_old", "%d service(s)" % len(rows), old=n["Old"], measured=live)
    return {"verdict": "%d of %d HTTPS services (switched on) accept old TLS or weak ciphers%s." % (
        n["Old"], on, "; %d could not be judged" % n["Not known"] if n["Not known"] else ""),
        "rows": rows, "notes": notes, "new": _new_rows(diff)}


# --------------------------------------------------------------------------- #
#  the ticket                                                                  #
# --------------------------------------------------------------------------- #
def _ticket(node, ctx) -> dict:
    from . import diag_battery, fortinet_ticket as T, incidents
    a = _appliance(_s(node, ctx, "appliance"), diag_battery.PRODUCTS, "a Fortinet ticket")
    iid, number = _int(_s(node, ctx, "incident")), _s(node, ctx, "ticket_no")
    inc = incidents.get_visible(iid, ctx.user_obj) if iid else None
    if iid and inc is None:
        raise F.FlowError("that incident does not exist, or you may not see it")
    if number:
        if inc is None:
            raise F.FlowError("choose the incident the ticket number %s belongs to" % number)
        if ctx.armed:
            incidents.add_vendor_ticket(inc, "Fortinet", user=ctx.user, ticket_no=number,
                                        note="ticket for %s" % a.name)
            _audit("audit.fortinet_ticket.number", inc.ref, ticket=number, device=a.name)
        return {"made": False, "file": "", "text": "", "rows": [], "notes": [], "incident": inc.ref,
                "verdict": "Ticket %s was written on incident %s." % (number, inc.ref)}
    title, problem = _s(node, ctx, "title"), _s(node, ctx, "problem")
    if not title or not problem:
        raise F.FlowError("write a title and what fails: support reads that first")
    if not ctx.armed:
        return {"made": False, "file": "", "text": "", "rows": [], "notes": [], "incident": "",
                "verdict": "Simulation: %s would be asked and a ZIP made." % a.name}
    wanted = _lines(_s(node, ctx, "hide").lower().replace(",", "\n"))
    odd = [w for w in wanted if w not in T.HIDE_WORDS]
    if odd:
        raise F.FlowError("also hide: %r is not one of %s" % (odd[0], ", ".join(T.HIDE_WORDS)))
    hide = [T.HIDE_WORDS[w] for w in wanted]
    commands, _meta = diag_battery.get_battery(a.kind or "fortiweb")
    res = T.build(a, _client(a), run_id=ctx.run_id, title=title, problem=problem,
                  since=_s(node, ctx, "since"), impact=_s(node, ctx, "impact"),
                  tried=_s(node, ctx, "tried"), hide=hide,
                  minutes=min(1440, max(5, _int(_s(node, ctx, "minutes"), 60))),
                  days=min(90, max(1, _int(_s(node, ctx, "days"), 7))),
                  query=_s(node, ctx, "query"), commands=commands, user=ctx.user_obj,
                  report=lambda t: F.report(ctx, t))
    if inc is not None:
        incidents.add_note(inc, "Fortinet ticket package made for %s: %s (run #%s)" % (
            a.name, res["file"], ctx.run_id), user=ctx.user)
    _audit("audit.fortinet_ticket", a.name, file=res["file"], hidden=hide,
           missing=len(res["missing"]))
    who = res["device"]
    verdict = "The package for %s (%s, %s) is ready: %d KB." % (
        a.name, T.named(who["product"], who["version"]), who["serial"] or "serial number not read",
        res["size"] // 1024 + 1)
    if res["missing"]:
        verdict += " %d part(s) are missing: see the list." % len(res["missing"])
    return {"made": True, "file": res["file"], "text": res["text"], "rows": res["rows"],
            "verdict": verdict, "incident": inc.ref if inc is not None else "", "notes": [
                "SATOM sent nothing. Read the files before you upload them: names inside free "
                "text can stay.", "The package stays on this SATOM server for %d days."
                % T.KEEP_DAYS] + ["Logs: %s." % x for x in res["logs"]]}


def _fleet_export(node, ctx) -> dict:
    from . import fleet_export as X
    devs = X.devices(_lines(_s(node, ctx, "appliances")))
    if not devs:
        raise F.FlowError("none of those devices is one you may see")
    try:
        made = X.build(devs, _lines(_s(node, ctx, "columns")), _s(node, ctx, "filter"))
        text = X.as_text(made, _s(node, ctx, "format") or "csv",
                         _truthy(_s(node, ctx, "header", "yes")))
    except X.ExportError as exc:
        raise F.FlowError(str(exc)) from None
    _audit("audit.fleet_export", "%d device(s)" % len(devs), rows=len(made["rows"]),
           columns=made["columns"])
    return {"text": text, "rows": [dict(zip(made["columns"], r)) for r in made["rows"]],
            "count": len(made["rows"]), "date": X.stamp(),
            "verdict": "%s from %s." % (_n(len(made["rows"]), "line"), _n(len(devs), "device"))}


_RUN = {"fleet_export": _fleet_export, "url_check": _url_check, "dns_orphans": _dns_orphans, "fac_group_audit": _fac_group,
        "fac_token_audit": _fac_token, "access_review": _access_review, "fgt_path": _fgt_path,
        "fgt_rule_cleanup": _fgt_cleanup, "tls_old": _tls_old, "fortinet_ticket": _ticket}


def run(node: dict, ctx) -> tuple:
    kind = node.get("kind")
    _need(ctx, PERMISSION[kind])
    with _person(ctx):
        res = _RUN[kind](node, ctx)
    return "ok", fit(res, (("skipped",),)), res["verdict"]
