"""Are the published addresses right? -- and which DNS names lead nowhere.

The addresses are not typed: they are what SATOM already knows (the local copy
of the devices, the certificates, SPO Regex, the monitored service checks, the
HTTP Observatory and the bookmarks). :func:`inventory` collects them, one entry
per scheme + host + port with every place it came from; :func:`check_all` asks
each one: does it answer, where does it send the browser, is the certificate
good, and does DNS lead to the address the device really publishes.

WHAT IS DIALLED
---------------
``net_guard`` decides about every address (metadata, this node's own services).
On top of it a PRIVATE address is dialled only when SATOM knows it: a published
VIP, the external address of a FortiGate virtual IP, or a monitored service
check an administrator configured. A name or a redirect that leads to another
private address is reported, not followed. Where DNS leads somewhere SATOM may
not go, the VIP itself is asked with that name.
"""
from __future__ import annotations

import ipaddress
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlsplit

from ..extensions import db
from . import cert_inspect, dns_tool, net_guard, service_probes, txn_trace

WORKERS = 8
MAX_URLS = 500
MAX_HOPS = 6
#: One request, one address with all its redirects, one whole run (a run may
#: take 600 s: studio_flow).
TIMEOUT_S, URL_BUDGET_S, RUN_BUDGET_S = 6.0, 20.0, 460.0
REDIRECTS = (301, 302, 303, 307, 308)
TLS_PORTS = (443, 8443, 9443)
RIGHT, CHECK, WRONG, SKIPPED = "Right", "Look at it", "Wrong", "Not tested"
STATE = {RIGHT: "ok", CHECK: "ok", WRONG: "wrong", SKIPPED: "unknown"}


# --------------------------------------------------------------------------- #
#  the published services and their names (local copy only)                     #
# --------------------------------------------------------------------------- #
def _split(text) -> list[str]:
    return [x.strip() for x in str(text or "").replace(";", ",").split(",") if x.strip()]


def is_name(text) -> bool:
    return bool(dns_tool._FQDN_RE.match(str(text or "")))


def _port(label) -> int | None:
    tail = str(label or "").rsplit(":", 1)[-1].strip()
    return int(tail) if tail.isdigit() and 0 < int(tail) < 65536 else None


def _cached(ids, logicals) -> list:
    from ..models_cache import DeviceObject as D
    if not ids:
        return []
    return D.query.filter(D.appliance_id.in_(ids), D.logical_name.in_(logicals)).all()


def host_names(ids) -> dict:
    """``{(appliance id, policy or virtual server): {name: source}}`` from the
    cached Protected Hostnames, content routing and FortiADC objects."""
    from ..models_cache import DeviceObject as D
    root = "server_policy"
    hosts = _cached(ids, (root + "/allow_host/host-list",))
    match = _cached(ids, (root + "/http-content-routing-list/http_content_routing/"
                                 "content-routing-match-list",))
    parents = {}

    def policy_of(o):
        while o is not None and o.parent_id:
            if o.parent_id not in parents:
                parents[o.parent_id] = db.session.get(D, o.parent_id)
            o = parents[o.parent_id]
        return o.mkey if o is not None and o.logical_name == root else None
    out: dict = {}

    def add(aid, policy, name, source):
        name = str(name or "").strip().rstrip(".").lower()
        if policy and name:
            out.setdefault((aid, policy), {}).setdefault(name, source)
    for o in hosts:
        p = o.payload or {}
        if p.get("action", "allow") != "deny":
            add(o.appliance_id, policy_of(o), p.get("host"), "protected host name")
    for o in match:
        p = o.payload or {}
        if p.get("match-object") == "http-host" and p.get("match-condition") in (
                "equal", "match-equal", "is") and p.get("reverse") != "enable":
            add(o.appliance_id, policy_of(o), p.get("match-expression"), "content routing")
    routes: dict = {}
    for o in _cached(ids, ("load_balance_content_routing/match",)):
        p = o.payload or {}
        if p.get("object") == "http-host-header" and p.get("type") == "string" \
                and p.get("reverse") != "enable":
            top = db.session.get(D, o.parent_id) if o.parent_id else None
            if top is not None:
                routes.setdefault((o.appliance_id, top.mkey), []).append(p.get("content"))
    for o in _cached(ids, ("load_balance_virtual_server",)):
        p = o.payload or {}
        add(o.appliance_id, o.mkey, p.get("host-name"), "virtual server")
        for r in str(p.get("content-routing-list") or "").split():
            for name in routes.get((o.appliance_id, r), ()):
                add(o.appliance_id, o.mkey, name, "content routing")
    return out


def services(rows=None) -> list[dict]:
    """Every server policy and virtual server the person may see: where it
    listens and every name that leads to it."""
    rows = dns_tool.fleet_lb_rows() if rows is None else rows
    # The copies of one service on the members of a cluster are one service; a copy
    # with an address of its own stays (config sync does not carry the addresses).
    by_ip: dict = {}
    for r in rows:
        by_ip.setdefault(r.get("service_ip"), []).append(r)
    rows = [r for same in by_ip.values() for r in dns_tool.collapse_clusters(same)]
    names = host_names({r["_aid"] for r in rows if r.get("_aid")})
    adc = {(o.appliance_id, o.mkey): o.payload or {} for o in _cached(
        {r["_aid"] for r in rows if r.get("_kind") == "fortiadc"},
        ("load_balance_virtual_server",))}
    rules = dns_tool.spo_rules()
    out = []
    for r in rows:
        aid, policy = r.get("_aid"), r.get("policy") or ""
        found = dict(names.get((aid, policy), {}))
        sni = str(r.get("sni") or "")
        for n in _split(sni[sni.find("(") + 1:].rstrip(")")) if "(" in sni else ():
            found.setdefault(n.lower(), "SNI")
        for n in _split(r.get("cert_cn")):
            found.setdefault(n.lower().rstrip("."), "certificate")
        spo = dns_tool.spo_fqdn(policy, rules)
        if spo:
            found.setdefault(spo.lower().rstrip("."), "SPO Regex")
        http, https = _port(r.get("http")), _port(r.get("https"))
        vs = adc.get((aid, policy)) or {}
        if r.get("_kind") == "fortiadc" and http and not https and (
                str(vs.get("client_ssl_profile") or "").strip() or http in TLS_PORTS):
            http, https = None, http      # FortiADC has one port; the profile says if it is TLS
        vips = [ip for ip in (dns_tool.norm_ip(v) for v in _split(r.get("service_ip"))) if ip]
        out.append({"aid": aid, "device": r.get("gateway") or "", "name": policy,
                    "enabled": (r.get("status") or "enable") == "enable", "vips": vips,
                    "public": dns_tool.norm_ip(vs.get("public-ip")), "http": http,
                    "https": https,
                    "names": {n: s for n, s in found.items() if is_name(n)}})
    return out


def nat_map() -> dict:
    """``{external address: mapped address}`` of the cached FortiGate virtual IPs
    (one address each: a range has no single partner)."""
    from ..models import visible_appliances
    out = {}
    for o in _cached({a.id for a in visible_appliances().all()}, ("firewall_vip",)):
        p = o.payload or {}
        ext = dns_tool.norm_ip(p.get("extip"))
        mapped = p.get("mappedip")
        first = mapped[0].get("range") if isinstance(mapped, list) and mapped else mapped
        inner = dns_tool.norm_ip(first)
        if ext and inner:
            out[ext] = inner
    return out


# --------------------------------------------------------------------------- #
#  the addresses to test                                                       #
# --------------------------------------------------------------------------- #
def make_url(scheme, host, port) -> str:
    h = "[%s]" % host if ":" in host else host
    return "%s://%s%s/" % (scheme, h, "" if port == (443 if scheme == "https" else 80)
                           else ":%d" % port)


def _parts(url) -> tuple | None:
    try:
        u = urlsplit(str(url or "").strip())
        port = u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        return None
    if u.scheme not in ("http", "https") or not u.hostname:
        return None
    return u.scheme, u.hostname.rstrip(".").lower(), port, (u.path or "/") + (
        "?" + u.query if u.query else "")


def inventory(svcs=None, user=None) -> dict:
    """``{"urls": [...], "skipped": [...]}``. An entry: url, scheme, host, port,
    path, vips (where the devices publish it), public, service, sources, trusted."""
    svcs = services() if svcs is None else svcs
    urls, skipped = {}, []

    def add(scheme, host, port, source, svc=None, path="/", trusted=False):
        e = urls.setdefault((scheme, host, port), {
            "url": make_url(scheme, host, port)[:-1] + path, "scheme": scheme, "host": host,
            "port": port, "path": path, "vips": [], "public": [], "services": [],
            "sources": [], "trusted": False})
        if source not in e["sources"]:
            e["sources"].append(source)
        e["trusted"] = e["trusted"] or trusted
        if svc:
            e["vips"] += [v for v in svc["vips"] if v not in e["vips"]]
            if svc["public"] and svc["public"] not in e["public"]:
                e["public"].append(svc["public"])
            label = "%s: %s" % (svc["device"], svc["name"])
            if label not in e["services"]:
                e["services"].append(label)
    for s in svcs:
        label = "%s: %s" % (s["device"], s["name"])
        if not s["enabled"]:
            skipped.append({"Service": label, "Why": "switched off on the device"})
            continue
        ports = [(sch, s[sch]) for sch in ("http", "https") if s[sch]]
        if not s["vips"] or not ports:
            skipped.append({"Service": label, "Why": "SATOM's copy has no address or no port"})
            continue
        names = {n: src for n, src in s["names"].items() if not n.startswith("*.")}
        for n in s["names"]:
            if n.startswith("*."):
                skipped.append({"Service": label, "Why": "%s covers any name; there is no "
                                                         "single address to test" % n})
        for sch, port in ports:
            for n, src in names.items():
                add(sch, n, port, src, s)
            if not names:
                for v in s["vips"]:
                    add(sch, v, port, "address of the service", s)
    for source, url, trusted in _saved_urls(user):
        p = _parts(url)
        if p:
            add(p[0], p[1], p[2], source, path=p[3], trusted=trusted)
    out = sorted(urls.values(), key=lambda e: (e["host"], e["port"]))
    return {"urls": out, "skipped": skipped}


def _saved_urls(user):
    """Addresses people saved: service checks, the Observatory's scans, bookmarks."""
    from sqlalchemy import or_
    from ..models import visible_appliances
    from ..models_bookmarks import SCOPE_TEAM, Bookmark
    from ..models_observatory import ObservatoryScan
    from . import service_checks
    import json
    for c in service_checks.visible_checks():
        try:
            url = (json.loads(c.target_json or "{}") or {}).get("url")
        except ValueError:
            url = ""
        if url:
            yield "service check", url, True
    ids = {a.id for a in visible_appliances().all()}
    for (host,) in (ObservatoryScan.query.filter(ObservatoryScan.appliance_id.in_(ids))
                    .with_entities(ObservatoryScan.host).distinct().all() if ids else ()):
        if is_name(host):
            yield "HTTP Observatory", "https://%s/" % host, False
    mine = Bookmark.scope == SCOPE_TEAM
    if getattr(user, "id", None):
        mine = or_(mine, Bookmark.owner_user_id == user.id)
    for b in Bookmark.query.filter(Bookmark.kind == "link", mine).all():
        yield "bookmark", b.url, False


def choose(urls: list, picked: list, text: str = "") -> list:
    """The entries a person picked (none = all), narrowed by *text* (words that
    must all be in the address, the service or the source)."""
    if picked:
        urls = [e for e in urls if e["url"] in picked]
    words = str(text or "").lower().split()
    return [e for e in urls if all(
        w in " ".join([e["url"]] + e["services"] + e["sources"]).lower() for w in words)]


# --------------------------------------------------------------------------- #
#  one address                                                                 #
# --------------------------------------------------------------------------- #
def refusal(ip: str, port: int, known) -> str:
    """Why SATOM does not connect to *ip*, or ''."""
    why = net_guard.denial_reason(ip) or net_guard.port_denial_reason(port) \
        or net_guard.node_denial_reason(ip, port, allow_loopback=False)
    if why:
        return why
    if not ipaddress.ip_address(ip).is_global and ip not in known:
        return "a private address SATOM does not know"
    return ""


def dns_says(e: dict, answers: list | None, vip_owner: dict, nat: dict) -> tuple[str, str]:
    """``(verdict, text)`` of the DNS half. *answers*: None = nobody to ask."""
    if dns_tool._is_ip(e["host"]):
        return RIGHT, "no name: tested by its address"
    if answers is None:
        return SKIPPED, "no DNS resolver is configured"
    if not answers:
        return WRONG, "no DNS server gives an address for this name"
    shown = ", ".join(answers)
    if not e["vips"]:
        return RIGHT, shown
    good = set(e["vips"]) | set(e["public"])
    match = [ip for ip in answers if ip in good or nat.get(ip) in good]
    if len(match) == len(answers):
        return RIGHT, "%s, the address of the service" % shown
    if match:
        return CHECK, "%s: only %s is the address of the service" % (shown, ", ".join(match))
    others = sorted({vip_owner[ip] for ip in answers if ip in vip_owner})
    if others:
        return WRONG, "%s belongs to %s, not to this service (%s)" % (
            shown, "; ".join(others[:3]), ", ".join(e["vips"]))
    if all(ipaddress.ip_address(ip).is_global for ip in answers) and not any(
            ipaddress.ip_address(v).is_global for v in e["vips"]):
        return CHECK, ("%s is a public address and the service has %s: SATOM knows no "
                       "translation between them, so it cannot tell" % (
                           shown, ", ".join(e["vips"])))
    return WRONG, "%s is not the address of the service (%s)" % (shown, ", ".join(e["vips"]))


def cert_says(cert: dict | None, host: str) -> tuple[str, str]:
    if not cert or cert.get("days_left") is None:
        return WRONG, (cert or {}).get("error") or "no certificate could be read"
    days, bad, look = int(cert["days_left"]), [], []
    text = "%d days left" % days
    if days < 0:
        bad.append("expired %d days ago" % -days)
    elif days <= cert_inspect.EXPIRY_CRIT_DAYS:
        bad.append("ends in %d days" % days)
    elif days <= cert_inspect.EXPIRY_WARN_DAYS:
        look.append("ends in %d days" % days)
    if not dns_tool._is_ip(host):       # an address has no name to compare
        if cert.get("hostname_ok") is False:
            bad.append("is not for this name")
        elif cert.get("chain_ok") is False and days >= 0:
            bad.append("is not trusted (%s)" % (cert.get("error") or "chain incomplete"))
    if bad:
        return WRONG, "the certificate " + " and ".join(bad)
    return (CHECK, "the certificate " + look[0]) if look else (RIGHT, text)


def walk(e: dict, ip: str, known, resolve, *, send=txn_trace.send, clock=time.monotonic) -> dict:
    """Ask the address and follow what it answers. ``{verdict, say, status, ms,
    hops: [text], error}``."""
    deadline = clock() + URL_BUDGET_S
    scheme, host, port, path = e["scheme"], e["host"], e["port"], e["path"]
    hops, seen, first_ms, cookies, plain = [], set(), None, False, ""
    status = None

    def done(verdict, say):
        return {"verdict": verdict, "say": say, "status": status, "ms": first_ms, "hops": hops}
    while True:
        url = make_url(scheme, host, port)[:-1] + path
        if url in seen:
            if cookies:
                return done(CHECK, "it comes back to %s; it sets a cookie and SATOM keeps "
                                   "none, so a browser may get further" % url)
            return done(WRONG, "it sends the browser round in a circle (%s)" % url)
        seen.add(url)
        left = deadline - clock()
        if left <= 0:
            return done(WRONG, "no complete answer in %d s" % URL_BUDGET_S)
        name = host if port == (443 if scheme == "https" else 80) else "%s:%d" % (host, port)
        leg = send(ip, port, host=name, sni=host, path=path, scheme=scheme,
                   headers={"User-Agent": "SATOM-URL-check/1", "Accept": "*/*"},
                   timeout=min(TIMEOUT_S, left))
        if first_ms is None:
            first_ms = (leg.get("timing") or {}).get("total_ms")
        if not leg.get("status"):
            err = leg.get("error") or "no HTTP answer"
            if hops and ipaddress.ip_address(ip).is_global:
                return done(CHECK, "it redirects to %s, which SATOM cannot reach (%s)" % (
                    url, err))
            return done(WRONG, "it does not answer (%s)" % err)
        status = leg["status"]
        cookies = cookies or bool(leg.get("set_cookie"))
        if status not in REDIRECTS or not leg.get("location"):
            break
        nxt = _parts(urljoin(url, leg["location"]))
        if nxt is None:
            return done(WRONG, "it redirects to something that is not a web address")
        if scheme == "https" and nxt[0] == "http":
            plain = "it sends the browser from https to http"
        hops.append("%d to %s" % (status, make_url(*nxt[:3])[:-1] + nxt[3].split("?")[0]))
        if len(hops) > MAX_HOPS:
            return done(WRONG, "more than %d redirects" % MAX_HOPS)
        if nxt[1] != host:
            ips = resolve(nxt[1])
            if not ips:
                return done(WRONG, "it redirects to %s, a name without a DNS answer" % nxt[1])
            ip = next((x for x in ips if not refusal(x, nxt[2], known)), "")
            if not ip:
                return done(CHECK, "it redirects to %s (%s), %s: not followed" % (
                    nxt[1], ips[0], refusal(ips[0], nxt[2], known)))
        elif refusal(ip, nxt[2], known):
            return done(CHECK, "it redirects to port %d: not followed (%s)" % (
                nxt[2], refusal(ip, nxt[2], known)))
        scheme, host, port, path = nxt
    if status >= 500:
        return done(WRONG, "it answers with an error (%d)" % status)
    if plain:
        return done(WRONG, plain)
    if status in (401, 407):
        return done(RIGHT, "it answers and asks to sign in")
    if status >= 400:
        return done(CHECK, "it answers %d (%s)" % (
            status, {403: "refused", 404: "page not found"}.get(status, "request not accepted")))
    return done(RIGHT, "it answers")


ORDER = (WRONG, CHECK, SKIPPED, RIGHT)


def check_one(e: dict, answers, *, known, vip_owner, nat, resolve, send=txn_trace.send,
              tls=None) -> dict:
    """One table row for one address."""
    is_ip = dns_tool._is_ip(e["host"])
    d_verdict, d_text = dns_says(e, answers, vip_owner, nat)
    known = set(known) | (set(answers or ()) if e["trusted"] else set())
    ips = [e["host"]] if is_ip else list(answers or ()) + e["vips"]
    why = [refusal(ip, e["port"], known) for ip in ips]
    ip = next((x for x, no in zip(ips, why) if not no), "")
    row = {"Verdict": SKIPPED, "Address": e["url"], "What SATOM saw": "", "Answer": "",
           "ms": None, "Redirects": "", "Certificate": "", "DNS": d_text,
           "Service": ", ".join(e["services"]), "Known from": ", ".join(e["sources"])}
    if not ip:
        row["What SATOM saw"] = ("not asked: %s is %s" % (ips[0], why[0])) if ips else d_text
        row["Verdict"] = d_verdict if d_verdict == WRONG else SKIPPED
        return row
    seen = walk(e, ip, known, resolve, send=send)
    verdicts, says = [seen["verdict"]], [seen["say"]]
    if e["scheme"] == "https" and seen["status"]:
        probe = (tls or service_probes.run)("tls", {"host": ip, "port": e["port"],
                                                    "sni": e["host"], "verify_tls": True},
                                            timeout=TIMEOUT_S)
        c_verdict, c_text = cert_says(probe.cert, e["host"])
        row["Certificate"] = c_text
        verdicts.append(c_verdict)
        if c_verdict != RIGHT:
            says.append(c_text)
    if not is_ip and d_verdict != SKIPPED:
        verdicts.append(d_verdict)
        if d_verdict != RIGHT:
            says.append("DNS: " + d_text)
    if not is_ip and ip not in (answers or ()):
        says.append("asked at %s, the address of the service" % ip)
    row.update({"Verdict": min(verdicts, key=ORDER.index), "What SATOM saw": "; ".join(says),
                "Answer": seen["status"] or "", "ms": seen["ms"],
                "Redirects": " > ".join(seen["hops"])})
    return row


def resolve_names(names) -> dict | None:
    """``{name: [addresses]}`` over every enabled resolver; None = there is none."""
    servers = [s for s in dns_tool.dns_servers() if s.get("enabled", True)]
    if not servers:
        return None
    names = sorted({n for n in names if n and dns_tool.valid_dig_name(n)})
    found = dns_tool.lookup_many(names, servers)
    out = {}
    for n in names:
        out[n] = list(dict.fromkeys(ip for s in servers for ip in dns_tool.answer_ips(
            found.get((n, s["name"])))))
    return out


def check_all(entries: list, svcs: list, report=None) -> dict:
    """``{"rows", "left"}`` -- the rows, worst first; *left* = not reached in time."""
    from flask import current_app
    app = current_app._get_current_object()
    t_end = time.monotonic() + RUN_BUDGET_S
    vip_owner = {}
    for s in svcs:
        for v in s["vips"]:
            vip_owner.setdefault(v, "%s: %s" % (s["device"], s["name"]))
    nat = nat_map()
    known = set(vip_owner) | set(nat)
    names = {e["host"] for e in entries if not dns_tool._is_ip(e["host"])}
    answers = resolve_names(names)

    def resolve(name):
        if dns_tool._is_ip(name):
            return [name]
        if answers is not None and name in answers:
            return answers[name]
        return (resolve_names([name]) or {}).get(name) or []

    def one(e):
        if time.monotonic() > t_end:
            return None
        with app.app_context():     # net_guard and the trust store read settings
            return check_one(e, None if answers is None else answers.get(e["host"]),
                             known=known, vip_owner=vip_owner, nat=nat, resolve=resolve)
    rows, left = [], 0
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for n, (e, r) in enumerate(zip(entries, pool.map(one, entries)), start=1):
            if r is None:
                left += 1
                r = {"Verdict": SKIPPED, "Address": e["url"], "What SATOM saw":
                     "the time of this run was over", "Answer": "", "ms": None, "Redirects": "",
                     "Certificate": "", "DNS": "", "Service": ", ".join(e["services"]),
                     "Known from": ", ".join(e["sources"])}
            rows.append(r)
            if report:
                report("%d of %d addresses" % (n, len(entries)))
    rows.sort(key=lambda r: (ORDER.index(r["Verdict"]), r["Address"]))
    return {"rows": rows, "left": left}


# --------------------------------------------------------------------------- #
#  names without a service, services without a name                            #
# --------------------------------------------------------------------------- #
def backend_records() -> tuple[list, list, int]:
    """``([{name, ip, where}], [problems], backends asked)`` of every DNS backend."""
    from . import dns_providers
    out, bad, asked = [], [], 0
    for row in dns_providers.enabled_backends("dns"):
        zones = row.zone_list()
        if not zones:
            bad.append("%s has no zones set (Settings > DNS Records), so its records could not "
                       "be listed" % row.name)
            continue
        asked += 1
        for zone in zones:
            try:
                recs = row.instance().list_records("", zone)
            except Exception as exc:  # noqa: BLE001 -- one backend never hides the others
                bad.append("%s, zone %s: %s" % (row.name, zone, exc))
                continue
            if len(recs) >= 200:
                bad.append("%s, zone %s: only the first %d records were given" % (
                    row.name, zone, len(recs)))
            for r in recs:
                ip = dns_tool.norm_ip(r.value) if r.type in ("A", "AAAA", "") else ""
                if ip:
                    out.append({"name": r.name, "ip": ip, "where": row.name})
    return out, bad, asked


def certificate_names() -> dict:
    """Names of the certificates in the Certificate Manager and on the devices."""
    from ..models import DeviceCertificate, ManagedCertificate, visible_appliances
    ids = {a.id for a in visible_appliances().all()}
    out = {}
    for c in DeviceCertificate.query.filter(DeviceCertificate.appliance_id.in_(ids)).all() \
            if ids else ():
        for n in [c.cn] + list(c.sans or []):
            if is_name(n):
                out.setdefault(n.lower().rstrip("."), "certificate %s on a device" % c.name)
    for c in ManagedCertificate.query.filter(ManagedCertificate.revoked_at.is_(None),
                                             ManagedCertificate.archived_at.is_(None)).all():
        import json
        for n in json.loads(c.sans_json or "[]"):
            if is_name(n):
                out.setdefault(str(n).lower().rstrip("."), "certificate %s" % c.name)
    return {n: s for n, s in out.items() if not n.startswith("*.")}


def in_use(ip: str) -> bool:
    """Is the address in any device's configuration, also of devices the person
    does not see and as a pool member? Then its name is no orphan."""
    from sqlalchemy import Text, cast, or_
    from ..models_cache import DeviceObject as D
    text = cast(D.payload, Text)
    return D.query.filter(or_(text.like('%"' + ip + '"%'), text.like('%"' + ip + '/%'))
                          ).first() is not None


def orphans(records: list, now_vips: dict, before: dict, used=in_use) -> tuple[list, int]:
    """Pure. *records* ``[{name, ip, where}]``; *now_vips* ``{ip: service}``;
    *before* ``{ip: {"service", "last_seen"}}`` seen by earlier checks."""
    nets = {ipaddress.ip_network(ip + "/24", strict=False) for ip in now_vips if ":" not in ip}
    rows, elsewhere, busy = [], 0, {}
    for r in records:
        ip = r["ip"]
        if ip in now_vips:
            continue
        near = ":" not in ip and any(ipaddress.ip_address(ip) in n for n in nets)
        if (ip in before or near) and ip not in busy:
            busy[ip] = used(ip)
        if busy.get(ip):
            continue
        if ip in before:
            b = before[ip]
            rows.append({"Verdict": "Orphan", "Name": r["name"], "Points to": ip,
                         "Why": "it was the address of %s until %s; no device has it now" % (
                             b["service"], b["last_seen"]), "Known from": r["where"]})
        elif near:
            rows.append({"Verdict": "Look at it", "Name": r["name"], "Points to": ip,
                         "Why": "the address is in a network where services live, but no "
                                "device SATOM manages has it", "Known from": r["where"]})
        else:
            elsewhere += 1
    rows.sort(key=lambda r: (r["Verdict"] != "Orphan", r["Name"]))
    return rows, elsewhere


def nameless(svcs: list, answers: dict, ptr: dict) -> list:
    """Services nobody can reach by a name: none known, or none that leads there."""
    rows = []
    for s in svcs:
        if not s["enabled"] or not s["vips"]:
            continue
        names = [n for n in s["names"] if not n.startswith("*.")]
        good = set(s["vips"]) | {s["public"]}
        if any(good & set(answers.get(n) or ()) for n in names) or any(
                ptr.get(v) for v in s["vips"]):
            continue
        rows.append({"Service": "%s: %s" % (s["device"], s["name"]),
                     "Address": ", ".join(s["vips"]),
                     "Why": ("no name leads to it: %s" % "; ".join(
                         "%s %s" % (n, "gives " + ", ".join(answers[n]) if answers.get(n)
                                    else "has no DNS answer") for n in names[:4])) if names else
                     "SATOM knows no name for it, and its address has no reverse DNS name"})
    return rows
