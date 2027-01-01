"""Python Studio > Examples -- working bundles an author installs with one click.

Each bundle is a set of Studio objects that belong together -- connections,
data stores, Script Library scripts and apps -- written against the real
answers of the systems they talk to (FortiOS 8.0 REST API, NetBox 4 REST
API). Installing creates what is missing and leaves alone what exists: an
object with the same id is never overwritten, so re-installing after editing
an example keeps the edits. The installed objects are TEMPLATES
(:func:`is_template`): since 2026-10-23 they are never deleted -- the bundle
has no Remove any more and every Studio delete refuses them; an app can be
disabled or reset instead (operator request).

Every id starts with ``ex-``, so an example can never collide with real work,
and every connection is created WITHOUT a secret and pointed at a placeholder
host: nothing reaches a device until the administrator has entered its
address and its token on the connection page.

What each bundle shows:

* ``fortigate-policy`` -- an APP BUILT ONLY FROM THE DIAGRAM: three API calls
  to a FortiGate (route lookup → ``policy-lookup`` → the matching rule from
  ``cmdb``), two decisions, an output, and actions on it (save to a data
  store, download, raise a change request). Plus the same lookup as a
  Script Library script.
* ``netbox-ip`` -- a SCRIPT that calls a Connection (``satom_script.
  connection``) and an app whose diagram RUNS that script.
* ``traffic-explainer`` -- one script using TWO connections (FortiGate and
  NetBox): who owns both ends of a flow and which rule decides it.
* ``site-contacts`` -- DATA STORES with no external system at all: a list
  field fed by a store, a query and an upsert. Works the moment it is
  installed, and is published so it appears under Operations > Plugins.
"""
from __future__ import annotations

import json
import textwrap

FGT_CONN = "ex-fortigate"
NB_CONN = "ex-netbox"

# --------------------------------------------------------------------------- #
#  scripts                                                                     #
# --------------------------------------------------------------------------- #
FGT_SCRIPT = textwrap.dedent('''\
    """Which FortiGate rule lets this traffic through?

    The answer comes from the FortiGate itself, never from a copy of its
    rules: the ingress interface is the one it routes the SOURCE through
    (monitor/router/lookup), the verdict is its own policy-lookup, and the
    matching rule is read back from the configuration (cmdb/firewall/policy).

    Connection ex-fortigate: https://<fortigate>/api/v2, Bearer = the token of
    a REST API administrator with a read-only profile. The token never enters
    this script: SATOM adds it to each call.
    """
    from satom_script import connection, inputs, log, result

    fgt = connection("ex-fortigate")
    PROTOCOLS = {"tcp": 6, "udp": 17, "icmp": 1}


    def get(path, **params):
        r = fgt.get(path, params=params or None)
        r.raise_for_status()            # HTTP 4xx/5xx -> the run fails, saying why
        return (r.json() or {}).get("results")


    def names(rule, key):
        return ", ".join(x.get("name", "") for x in rule.get(key) or [])


    src = inputs["source"].strip()
    dst = inputs["destination"].strip()
    proto = inputs.get("protocol") or "tcp"
    port = inputs.get("port")

    route = get("/monitor/router/lookup", destination=src) or {}
    entries = route.get("entries") or []
    if not entries:
        result({"source": src, "destination": dst, "verdict": "no route",
                "note": "the FortiGate has no route to the source address"})
        raise SystemExit(0)
    ingress = entries[0]["interface"]
    log("%s enters the FortiGate through %s" % (src, ingress))

    query = {"srcintf": ingress, "sourceip": src, "dest": dst,
             "protocol": str(PROTOCOLS[proto])}
    if proto == "icmp":
        query.update(icmptype="8", icmpcode="0")
    else:
        query["destport"] = str(int(port or 0))
    lookup = get("/monitor/firewall/policy-lookup", **query) or {}

    out = {"source": src, "destination": dst, "protocol": proto, "port": port,
           "ingress": ingress, "match": bool(lookup.get("match"))}
    if lookup.get("match"):
        pid = int(lookup["policy_id"])
        rule = (get("/cmdb/firewall/policy/%d" % pid,
                    format="policyid|name|srcintf|dstintf|srcaddr|dstaddr|service|action|status")
                or [{}])[0]
        out.update(policy_id=pid, policy_name=rule.get("name", ""),
                   action=lookup.get("policy_action") or rule.get("action", ""),
                   src_addr=names(rule, "srcaddr"), dst_addr=names(rule, "dstaddr"),
                   service=names(rule, "service"), egress=names(rule, "dstintf"))
    else:
        out.update(policy_id=None, policy_name="(no rule matches)",
                   action=lookup.get("sec_default_action") or "deny",
                   note="no rule matches: the implicit deny applies")
    log("verdict: %s" % out["action"])
    result(out)
''')

NETBOX_SCRIPT = textwrap.dedent('''\
    """Who owns this IP address? (NetBox)

    Two reads from NetBox: the IP address record (status, DNS name, tenant,
    the device and interface it is assigned to) and every prefix that
    contains it, most specific first (VLAN, role, scope, tenant).

    Connection ex-netbox: https://<netbox>/api, authentication "API key",
    header Authorization, secret "Token <key>" (a NetBox v1 token) -- or
    authentication Bearer with a v2 token (NetBox 4.5+).

    The SATOM block below is the script's form and settings: SATOM reads it
    when the script is saved (it never runs it).
    """
    SATOM = {
        "name": "NetBox IP owner (example)",
        "description": "The NetBox record and the prefixes of one IP address.",
        "inputs": {"ip": {"label": "IP address", "type": "text", "required": True}},
        "connections": ["ex-netbox"],
        "network": "none",
        "timeout": 60,
    }

    import ipaddress

    from satom_script import connection, inputs, log, result

    nb = connection("ex-netbox")


    def label(obj, *keys):
        """The first present key of a nested NetBox object, as text."""
        if not isinstance(obj, dict):
            return obj or ""
        for k in keys:
            if obj.get(k) not in (None, ""):
                return obj[k]
        return ""


    ip = str(ipaddress.ip_address(inputs["ip"].strip()))   # refuses a non-address
    addrs = nb.get("/ipam/ip-addresses/", params={"address": ip}).raise_for_status().json()
    prefixes = nb.get("/ipam/prefixes/", params={"contains": ip, "limit": 50}) \\
        .raise_for_status().json()

    records = []
    for a in addrs.get("results") or []:
        obj = a.get("assigned_object") or {}
        records.append({
            "address": a.get("address"),
            "status": label(a.get("status"), "value"),
            "dns_name": a.get("dns_name") or "",
            "tenant": label(a.get("tenant"), "name"),
            "vrf": label(a.get("vrf"), "name") or "global",
            "device": label(obj.get("device") or obj.get("virtual_machine"), "name"),
            "interface": label(obj, "name"),
            "description": a.get("description") or "",
        })
    nets = sorted(prefixes.get("results") or [],
                  key=lambda p: ipaddress.ip_network(p["prefix"]).prefixlen, reverse=True)
    networks = [{
        "prefix": p.get("prefix"),
        "vlan": ("%s (%s)" % (label(p.get("vlan"), "name"), label(p.get("vlan"), "vid"))
                 if p.get("vlan") else ""),
        "role": label(p.get("role"), "name"),
        "scope": label(p.get("scope") or p.get("site"), "name", "display"),
        "tenant": label(p.get("tenant"), "name"),
        "status": label(p.get("status"), "value"),
    } for p in nets]
    log("%d address record(s), %d prefix(es)" % (len(records), len(networks)))
    result({"ip": ip, "owner": records[0] if records else None,
            "addresses": records, "prefixes": networks,
            "most_specific": networks[0]["prefix"] if networks else None})
''')

EXPLAINER_SCRIPT = textwrap.dedent('''\
    """Explain a flow: who owns both ends (NetBox) and which rule decides it
    (FortiGate). One script, two connections -- each call goes out with its
    own connection's credential, and the script holds neither.
    """
    import ipaddress

    from satom_script import connection, inputs, log, result

    fgt = connection("ex-fortigate")
    nb = connection("ex-netbox")
    PROTOCOLS = {"tcp": 6, "udp": 17}


    def fgt_get(path, **params):
        r = fgt.get(path, params=params)
        r.raise_for_status()
        return (r.json() or {}).get("results")


    def owner(ip):
        """The NetBox view of one address; None when NetBox does not know it."""
        try:
            a = nb.get("/ipam/ip-addresses/", params={"address": ip}).raise_for_status().json()
            p = nb.get("/ipam/prefixes/", params={"contains": ip}).raise_for_status().json()
        except Exception as exc:    # NetBox down: the flow is still explained
            log("NetBox: %s" % exc)
            return None
        rec = (a.get("results") or [{}])[0]
        obj = rec.get("assigned_object") or {}
        nets = sorted(p.get("results") or [],
                      key=lambda x: ipaddress.ip_network(x["prefix"]).prefixlen, reverse=True)
        return {"dns_name": rec.get("dns_name") or "",
                "device": ((obj.get("device") or {}).get("name") or ""),
                "tenant": ((rec.get("tenant") or {}).get("name") or ""),
                "prefix": nets[0]["prefix"] if nets else ""}


    src = str(ipaddress.ip_address(inputs["source"].strip()))
    dst = str(ipaddress.ip_address(inputs["destination"].strip()))
    proto = inputs.get("protocol") or "tcp"
    port = int(inputs.get("port") or 443)

    ingress = ((fgt_get("/monitor/router/lookup", destination=src) or {})
               .get("entries") or [{}])[0].get("interface")
    verdict = {"match": False, "action": "no route"}
    if ingress:
        pl = fgt_get("/monitor/firewall/policy-lookup", srcintf=ingress, sourceip=src,
                     dest=dst, protocol=str(PROTOCOLS[proto]), destport=str(port)) or {}
        verdict = {"match": bool(pl.get("match")), "policy_id": pl.get("policy_id") or None,
                   "action": pl.get("policy_action") or pl.get("sec_default_action") or "deny"}
    log("%s -> %s %s/%d: %s" % (src, dst, proto, port, verdict["action"]))
    result({"flow": "%s -> %s %s/%d" % (src, dst, proto, port), "ingress": ingress,
            **verdict, "source_owner": owner(src), "destination_owner": owner(dst)})
''')


# --------------------------------------------------------------------------- #
#  apps                                                                        #
# --------------------------------------------------------------------------- #
def _n(key, kind, label, x, y, **params):
    return {"key": key, "kind": kind, "label": label, "x": x, "y": y, "params": params}


def _e(src, dst, branch="always"):
    return {"src": src, "dst": dst, "branch": branch}


_FGT_RECORD_MATCH = (
    "{{ {'source': form.source, 'destination': form.destination, "
    "'protocol': form.protocol, 'port': form.port, 'ingress': srcintf, "
    "'policy_id': verdict.policy_id, 'policy_name': rule.name, "
    "'action': verdict.policy_action, "
    "'src_addr': rule.srcaddr | map(attribute='name') | join(', '), "
    "'dst_addr': rule.dstaddr | map(attribute='name') | join(', '), "
    "'service': rule.service | map(attribute='name') | join(', '), "
    "'checked_by': run.user} }}")
_FGT_RECORD_DENY = (
    "{{ {'source': form.source, 'destination': form.destination, "
    "'protocol': form.protocol, 'port': form.port, 'ingress': srcintf, "
    "'policy_id': none, 'policy_name': '(no rule matches)', "
    "'action': verdict.sec_default_action | default('deny'), "
    "'src_addr': '', 'dst_addr': '', 'service': '', 'checked_by': run.user} }}")

FGT_APP_GRAPH = {
    "nodes": [
        _n("start", "start", "Start", 80, 30),
        _n("route", "api_call", "Route back to the source", 80, 130,
           connection=FGT_CONN, method="GET", path="/monitor/router/lookup",
           query='{"destination": "{{ form.source }}"}',
           extract="results.entries[0].interface", save_as="srcintf"),
        _n("has_route", "decision", "Is there a route?", 80, 230,
           left="{{ srcintf | default('') }}", op="not_empty", right=""),
        _n("lookup", "api_call", "Ask the FortiGate (policy-lookup)", 80, 330,
           connection=FGT_CONN, method="GET", path="/monitor/firewall/policy-lookup",
           query='{"srcintf": "{{ srcintf }}", "sourceip": "{{ form.source }}", '
                 '"dest": "{{ form.destination }}", '
                 '"protocol": "{{ {\'tcp\': 6, \'udp\': 17}[form.protocol] }}", '
                 '"destport": "{{ form.port }}"}',
           extract="results", save_as="verdict"),
        _n("matched", "decision", "Does a rule match?", 80, 430,
           left="{{ verdict.match }}", op="true", right=""),
        _n("rule", "api_call", "Read the rule", 80, 530,
           connection=FGT_CONN, method="GET",
           path="/cmdb/firewall/policy/{{ verdict.policy_id }}",
           query='{"format": "policyid|name|srcintf|dstintf|srcaddr|dstaddr|service|action|status"}',
           extract="results[0]", save_as="rule"),
        _n("record_match", "set", "Verdict: the rule", 80, 630, name="record",
           value=_FGT_RECORD_MATCH),
        _n("record_deny", "set", "Verdict: implicit deny", 360, 530, name="record",
           value=_FGT_RECORD_DENY),
        _n("show", "output", "Show the verdict", 80, 730, value="{{ record }}",
           title="Verdict of the FortiGate", view="keyvalue"),
        _n("end", "end", "End", 80, 830),
        _n("no_route", "fail", "No route", 360, 230,
           message="The FortiGate has no route to {{ form.source }}."),
        _n("api_failed", "fail", "The FortiGate did not answer", 640, 330,
           message="The FortiGate did not answer: {{ last_error.message }}"),
    ],
    "edges": [
        _e("start", "route"), _e("route", "has_route", "ok"), _e("route", "api_failed", "error"),
        _e("has_route", "lookup", "yes"), _e("has_route", "no_route", "no"),
        _e("lookup", "matched", "ok"), _e("lookup", "api_failed", "error"),
        _e("matched", "rule", "yes"), _e("matched", "record_deny", "no"),
        _e("rule", "record_match", "ok"), _e("rule", "api_failed", "error"),
        _e("record_match", "show"), _e("record_deny", "show"), _e("show", "end"),
    ],
}

FLOW_FIELDS = [
    {"name": "source", "label": "Source IP", "type": "text", "required": True,
     "help": "The address the traffic comes from, e.g. 192.0.2.10"},
    {"name": "destination", "label": "Destination IP", "type": "text", "required": True,
     "help": "The address it goes to, e.g. 198.51.100.20"},
    {"name": "protocol", "label": "Protocol", "type": "select", "options": "tcp\nudp",
     "default": "tcp"},
    {"name": "port", "label": "Destination port", "type": "number", "required": True,
     "default": "443"},
]

SCRIPT_FLOW_FIELDS = [
    {"name": "source", "label": "Source IP", "type": "text", "required": True},
    {"name": "destination", "label": "Destination IP", "type": "text", "required": True},
    {"name": "protocol", "label": "Protocol", "type": "select", "options": ["tcp", "udp", "icmp"],
     "default": "tcp"},
    {"name": "port", "label": "Destination port", "type": "number", "default": 443,
     "help": "Ignored for icmp"},
]


def _fgt_actions(cr_key: str) -> list[dict]:
    acts = [
        {"key": "log", "label": "Save to the lookup log", "kind": "save_store",
         "params": {"store": "ex-policy-lookups", "mode": "insert", "rows": "{{ record }}"}},
        {"key": "csv", "label": "Download (CSV)", "kind": "download",
         "params": {"format": "csv", "value": "{{ [record] }}", "filename": "policy-lookup"}},
    ]
    if cr_key:
        acts.append({"key": "ask", "label": "Ask for this access (change request)",
                     "kind": "change_request", "confirm": True,
                     "params": {"action": cr_key,
                                "title": "Open {{ form.protocol }}/{{ form.port }} "
                                         "{{ form.source }} -> {{ form.destination }}",
                                "reason": "Policy lookup by {{ run.user }}: {{ record.action }} "
                                          "({{ record.policy_name }}).",
                                "devices": "", "risk": "medium"}})
    return acts


NETBOX_APP_GRAPH = {
    "nodes": [
        _n("start", "start", "Start", 80, 30),
        _n("lookup", "script", "Run the NetBox script", 80, 130, script="ex-netbox-ip-owner",
           inputs='{"ip": "{{ form.ip }}"}', save_as="nb"),
        _n("known", "decision", "Does NetBox know it?", 80, 230,
           left="{{ nb.owner }}", op="not_empty", right=""),
        _n("owner", "output", "The owner", 80, 330, value="{{ nb.owner }}",
           title="Address record", view="keyvalue"),
        _n("nets", "output", "Its networks", 80, 430, value="{{ nb.prefixes }}",
           title="Prefixes that contain it (most specific first)", view="table"),
        _n("unknown", "output", "Unknown address", 360, 330,
           value="NetBox has no IP address record for {{ form.ip }}. "
                 "Most specific prefix: {{ nb.most_specific or 'none' }}.",
           title="Not documented", view="text"),
        _n("end", "end", "End", 80, 530),
        _n("failed", "fail", "NetBox failed", 360, 130,
           message="NetBox lookup failed: {{ last_error.message }}"),
    ],
    "edges": [
        _e("start", "lookup"), _e("lookup", "known", "ok"), _e("lookup", "failed", "error"),
        _e("known", "owner", "yes"), _e("known", "unknown", "no"),
        _e("owner", "nets"), _e("nets", "end"), _e("unknown", "end"),
    ],
}

EXPLAINER_APP_GRAPH = {
    "nodes": [
        _n("start", "start", "Start", 80, 30),
        _n("explain", "script", "Explain the flow", 80, 130, script="ex-traffic-explainer",
           inputs='{"source": "{{ form.source }}", "destination": "{{ form.destination }}", '
                  '"protocol": "{{ form.protocol }}", "port": "{{ form.port }}"}',
           save_as="flow"),
        _n("show", "output", "The answer", 80, 230, value="{{ flow }}",
           title="{{ flow.flow }}", view="json"),
        _n("end", "end", "End", 80, 330),
        _n("failed", "fail", "Failed", 360, 130, message="{{ last_error.message }}"),
    ],
    "edges": [_e("start", "explain"), _e("explain", "show", "ok"),
              _e("explain", "failed", "error"), _e("show", "end")],
}

CONTACT_LOOKUP_GRAPH = {
    "nodes": [
        _n("start", "start", "Start", 80, 30),
        _n("read", "store_query", "Read the site", 80, 130, store="ex-site-contacts",
           filter='{"site": "{{ form.site }}"}', limit="1", save_as="rows"),
        _n("show", "output", "Show the contact", 80, 230, value="{{ rows[0] }}",
           title="{{ form.site }}", view="keyvalue"),
        _n("end", "end", "End", 80, 330),
    ],
    "edges": [_e("start", "read"), _e("read", "show", "ok"), _e("show", "end")],
}

CONTACT_EDIT_GRAPH = {
    "nodes": [
        _n("start", "start", "Start", 80, 30),
        _n("write", "store_write", "Insert or update the site", 80, 130,
           store="ex-site-contacts", mode="upsert", match='{"site": "{{ form.site }}"}',
           values='{"site": "{{ form.site }}", "contact": "{{ form.contact }}", '
                  '"phone": "{{ form.phone }}", "email": "{{ form.email }}"}',
           save_as="written"),
        _n("read", "store_query", "Read it back", 80, 230, store="ex-site-contacts",
           filter='{"site": "{{ form.site }}"}', limit="1", save_as="rows"),
        _n("show", "output", "Saved", 80, 330, value="{{ rows[0] }}",
           title="Saved: {{ form.site }}", view="keyvalue"),
        _n("end", "end", "End", 80, 430),
    ],
    "edges": [_e("start", "write"), _e("write", "read", "ok"), _e("read", "show", "ok"),
              _e("show", "end")],
}


# --------------------------------------------------------------------------- #
#  the bundles                                                                 #
# --------------------------------------------------------------------------- #
FGT_CONNECTION = {
    "slug": FGT_CONN, "name": "FortiGate REST API (example)", "kind": "http",
    "form": {"base_url": "https://fortigate.example.com/api/v2", "auth": "bearer",
             "timeout": 15, "verify_tls": True,
             "description": "Example. Replace the host with your FortiGate, then paste the "
                            "token of a REST API administrator (System > Administrators > "
                            "Create New > REST API Admin) with a READ-ONLY profile and this "
                            "SATOM node as its trusted host."}}
NB_CONNECTION = {
    "slug": NB_CONN, "name": "NetBox REST API (example)", "kind": "http",
    "form": {"base_url": "https://netbox.example.com/api", "auth": "api_key",
             "header_name": "Authorization", "timeout": 15, "verify_tls": True,
             "description": "Example. Replace the host with your NetBox. Secret: "
                            "\"Token <key>\" (a v1 API token, read-only). With a v2 token "
                            "(NetBox 4.5+) choose Bearer and paste the token alone."}}

POLICY_STORE = {
    "slug": "ex-policy-lookups", "name": "Policy lookups (example)",
    "description": "Every verdict an operator chose to keep, from the FortiGate policy finder.",
    "columns": [
        {"name": "source", "type": "text", "required": True},
        {"name": "destination", "type": "text", "required": True},
        {"name": "protocol", "type": "text"}, {"name": "port", "type": "number"},
        {"name": "ingress", "type": "text"}, {"name": "policy_id", "type": "number"},
        {"name": "policy_name", "type": "text"}, {"name": "action", "type": "text"},
        {"name": "src_addr", "type": "text"}, {"name": "dst_addr", "type": "text"},
        {"name": "service", "type": "text"}, {"name": "checked_by", "type": "text"}]}

CONTACT_STORE = {
    "slug": "ex-site-contacts", "name": "Site contacts (example)",
    "description": "Who to call for each site. Read by the Site contact app, written by "
                   "the Edit site contact app.",
    "columns": [
        {"name": "site", "label": "Site", "type": "text", "required": True},
        {"name": "contact", "label": "Contact", "type": "text"},
        {"name": "phone", "label": "Phone", "type": "text"},
        {"name": "email", "label": "E-mail", "type": "text"}],
    "rows": [
        {"site": "Zurich DC", "contact": "NOC Zurich", "phone": "+41 44 000 00 00",
         "email": "noc-zrh@example.com"},
        {"site": "Mexico City DC", "contact": "NOC CDMX", "phone": "+52 55 0000 0000",
         "email": "noc-cdmx@example.com"},
        {"site": "Lab", "contact": "Lab team", "phone": "", "email": "lab@example.com"}]}

BUNDLES = [
    {"key": "fortigate-policy",
     "title": "FortiGate: which rule lets this traffic through?",
     "summary": "An app built only from the diagram: it asks the FortiGate for the route back "
                "to the source, runs the FortiGate's own policy-lookup and reads the matching "
                "rule. The operator can keep the verdict in a data store, download it, or ask "
                "for the access as a change request. The same lookup is included as a script.",
     "connections": [FGT_CONNECTION], "stores": [POLICY_STORE],
     "scripts": [{"slug": "ex-fortigate-policy-lookup",
                  "name": "FortiGate policy lookup (example)",
                  "description": "Which FortiGate rule matches a flow, asked to the FortiGate.",
                  "fields": SCRIPT_FLOW_FIELDS, "connections": [FGT_CONN], "network": "none",
                  "timeout": 60, "code": FGT_SCRIPT}],
     "apps": [{"slug": "ex-policy-finder", "name": "Policy finder (example)",
               "icon": "bi-signpost-split", "fields": FLOW_FIELDS, "graph": FGT_APP_GRAPH,
               "actions": "fortigate", "publish": False,
               "description": "Which FortiGate rule decides this flow, and act on the answer."}],
     "setup": ["Open the connection ex-fortigate: set the base URL to "
               "https://<your FortiGate>/api/v2 and paste the token of a read-only REST API "
               "administrator whose trusted host is this node.",
               "Press Test on the connection with the path /monitor/system/status.",
               "Open the app Policy finder (example), Test it (e.g. source 192.0.2.10, "
               "destination 198.51.100.20, tcp/443), choose its ADOMs and users, Publish."]},
    {"key": "netbox-ip",
     "title": "NetBox: who owns this IP address?",
     "summary": "A Script Library script that calls NetBox through a connection (it never sees "
                "the token), and an app whose diagram runs that script and shows the owner and "
                "the networks of the address.",
     "connections": [NB_CONNECTION], "stores": [],
     "scripts": [{"slug": "ex-netbox-ip-owner", "name": "NetBox IP owner (example)",
                  "description": "The NetBox record and the prefixes of one IP address.",
                  "fields": [{"name": "ip", "label": "IP address", "type": "text",
                              "required": True}],
                  "connections": [NB_CONN], "network": "none", "timeout": 60,
                  "code": NETBOX_SCRIPT}],
     "apps": [{"slug": "ex-ip-owner", "name": "IP owner (example)", "icon": "bi-diagram-3",
               "fields": [{"name": "ip", "label": "IP address", "type": "text",
                           "required": True, "help": "e.g. 192.0.2.10"}],
               "graph": NETBOX_APP_GRAPH, "actions": [
                   {"key": "json", "label": "Download (JSON)", "kind": "download",
                    "params": {"format": "json", "value": "{{ nb }}", "filename": "ip-owner"}}],
               "publish": False,
               "description": "Who owns an IP address and which networks contain it."}],
     "setup": ["Open the connection ex-netbox: set the base URL to https://<your NetBox>/api "
               "and the secret to \"Token <read-only API token>\".",
               "Press Test with the path /status/.",
               "Test the app IP owner (example), then Publish it."]},
    {"key": "traffic-explainer",
     "title": "Explain a flow (FortiGate + NetBox)",
     "summary": "One script with two connections: who owns both ends of a flow (NetBox) and "
                "which FortiGate rule decides it. Each call carries its own connection's "
                "credential; the script holds neither. Installs the two connections if they "
                "are missing.",
     "connections": [FGT_CONNECTION, NB_CONNECTION], "stores": [],
     "scripts": [{"slug": "ex-traffic-explainer", "name": "Explain a flow (example)",
                  "description": "Owners of both ends and the deciding FortiGate rule.",
                  "fields": [f for f in SCRIPT_FLOW_FIELDS if f["name"] != "protocol"] + [
                      {"name": "protocol", "label": "Protocol", "type": "select",
                       "options": ["tcp", "udp"], "default": "tcp"}],
                  "connections": [FGT_CONN, NB_CONN], "network": "none", "timeout": 90,
                  "code": EXPLAINER_SCRIPT}],
     "apps": [{"slug": "ex-traffic-explainer", "name": "Explain a flow (example)",
               "icon": "bi-arrow-left-right", "fields": FLOW_FIELDS,
               "graph": EXPLAINER_APP_GRAPH, "actions": [], "publish": False,
               "description": "Owners of both ends of a flow and the rule that decides it."}],
     "setup": ["Finish the setup of ex-fortigate and ex-netbox (see the two bundles above).",
               "Test the app Explain a flow (example), then Publish it."]},
    {"key": "site-contacts",
     "title": "Data stores: site contacts (works right away)",
     "summary": "No external system: a data store with three sample rows, an app whose list "
                "field is fed by that store and reads one row, and an app that inserts or "
                "updates a row (upsert). Both apps are published for Studio authors in every "
                "ADOM, so they appear under Operations > Plugins at once.",
     "connections": [], "stores": [CONTACT_STORE], "scripts": [],
     "apps": [{"slug": "ex-site-contact", "name": "Site contact (example)",
               "icon": "bi-telephone", "publish": True,
               "fields": [{"name": "site", "label": "Site", "type": "store_select",
                           "required": True, "store": "ex-site-contacts",
                           "value_col": "site", "label_col": "site"}],
               "graph": CONTACT_LOOKUP_GRAPH, "actions": [
                   {"key": "csv", "label": "Download (CSV)", "kind": "download",
                    "params": {"format": "csv", "value": "{{ rows }}", "filename": "contact"}}],
               "description": "Who to call for a site."},
              {"slug": "ex-site-contact-edit", "name": "Edit site contact (example)",
               "icon": "bi-pencil-square", "publish": True,
               "fields": [{"name": "site", "label": "Site", "type": "text", "required": True},
                          {"name": "contact", "label": "Contact", "type": "text"},
                          {"name": "phone", "label": "Phone", "type": "text"},
                          {"name": "email", "label": "E-mail", "type": "text"}],
               "graph": CONTACT_EDIT_GRAPH, "actions": [],
               "description": "Add a site, or change its contact (upsert on the site name)."}],
     "setup": ["Nothing to configure. Open Operations > Plugins > Site contact (example).",
               "To let other users run them, open each app > Settings and pick users or "
               "groups (Administrator > Access > Groups)."]},
]


# --------------------------------------------------------------------------- #
#  web hosts: nginx / Apache virtual hosts and their files (server connection) #
# --------------------------------------------------------------------------- #
WEB_CONN = "ex-web-server"
WEB_CONNECTION = {
    "slug": WEB_CONN, "name": "Web server (example)", "kind": "server",
    "form": {"host": "web01.example.com", "port": 22, "username": "satom-mon",
             "timeout": 20, "allow_writes": False,
             "description": "Example. Replace the host with your web server, Generate key, "
                            "run the installer shown on this page on the server (as root, "
                            "once), Fetch and trust its host key, then Test. Tick Allow "
                            "writes only when the apps may change the server."}}

_WEB_SERVER_FIELD = {"name": "server", "label": "Web server", "type": "select",
                     "options": ["nginx", "apache"], "default": "nginx", "required": True}
_WEB_VHOST_FIELD = {"name": "vhost", "label": "Virtual host (file name)", "type": "text",
                    "required": True}
_WEB_PATH_FIELD = {"name": "path", "label": "Path in the document root", "type": "text"}


def _web_ask(prompt, yes, x, y):
    """The question before something is deleted or switched off; "no" ends the run."""
    return _n("sure", "ask", "Please confirm", x, y, prompt=prompt, pass_label=yes, fail_label="Cancel")


def _web_call(op, args, *, outputs, x=80, ask=None):
    """start -> one satom-webctl call -> its outputs -> end (an error ends in
    a Fail step with the server's message). ``ask``: (question, yes button)
    of an operation that deletes."""
    nodes = [_n("start", "start", "Start", x, 30),
             _n("call", "server_call", "satom-webctl: %s" % op, x, 130, connection=WEB_CONN,
                operation=op, args=args, save_as="res")]
    edges = [_e("start", "call")]
    if ask:
        nodes.append(_web_ask(*ask, x + 280, 30))
        edges = [_e("start", "sure"), _e("sure", "call", "yes"), _e("sure", "end", "no")]
    prev, y = "call", 230
    for i, out in enumerate(outputs):
        key = "out%d" % i
        nodes.append(_n(key, "output", out.get("label", "Show"), x, y, **out["params"]))
        edges.append(_e(prev, key, "ok" if prev == "call" else "always"))
        prev, y = key, y + 100
    nodes.append(_n("end", "end", "End", x, y))
    nodes.append(_n("failed", "fail", "Failed", x + 280, 130, message="{{ last_error.message }}"))
    edges += [_e(prev, "end"), _e("call", "failed", "error")]
    return {"nodes": nodes, "edges": edges}


WEB_HOSTS_GRAPH = _web_call("vhosts.list", "{}", outputs=[{"label": "Virtual hosts", "params": {
    "value": "{{ res.vhosts }}", "title": "Virtual hosts", "view": "table",
    "row_actions": json.dumps([
        {"label": "Files", "app": "ex-web-files", "when": "{{ row.managed_root }}",
         "inputs": {"server": "{{ row.server }}", "vhost": "{{ row.name }}", "path": ""}},
        {"label": "Configuration", "app": "ex-web-vhost",
         "inputs": {"server": "{{ row.server }}", "vhost": "{{ row.name }}"}},
        {"label": "Disable", "app": "ex-web-vhost-toggle", "when": "{{ row.enabled }}",
         "inputs": {"server": "{{ row.server }}", "vhost": "{{ row.name }}", "action": "disable"}},
        {"label": "Enable", "app": "ex-web-vhost-toggle", "when": "{{ not row.enabled }}",
         "inputs": {"server": "{{ row.server }}", "vhost": "{{ row.name }}", "action": "enable"}},
        {"label": "Delete", "app": "ex-web-vhost-delete",
         "inputs": {"server": "{{ row.server }}", "vhost": "{{ row.name }}"}}])}}])

WEB_VHOST_GRAPH = _web_call(
    "vhost.get", '{"server": "{{ form.server }}", "name": "{{ form.vhost }}"}',
    outputs=[{"label": "Configuration", "params": {"value": "{{ res.content }}",
                                                   "title": "{{ res.name }}", "view": "text"}},
             {"label": "Details", "params": {
                 "value": "{{ {'server': res.server, 'vhost': res.name, 'enabled': res.enabled, "
                          "'sha256': res.sha256} }}", "title": "Details", "view": "keyvalue"}}])

WEB_VHOST_EDIT_GRAPH = _web_call(
    "vhost.put", '{"server": "{{ form.server }}", "name": "{{ form.vhost }}", '
                 '"content": "{{ form.content }}", "base_sha256": "{{ form.base }}"}',
    outputs=[{"label": "Result", "params": {"value": "{{ res }}", "title": "{{ form.vhost }}",
                                            "view": "keyvalue"}}])

WEB_VHOST_TOGGLE_GRAPH = {
    "nodes": [
        _n("start", "start", "Start", 80, 30),
        _n("which", "decision", "Enable?", 80, 130, left="{{ form.action == 'enable' }}", op="true"),
        _n("on", "server_call", "satom-webctl: vhost.enable", 80, 230, connection=WEB_CONN,
           operation="vhost.enable", args='{"server": "{{ form.server }}", "name": "{{ form.vhost }}"}',
           save_as="res"),
        _web_ask("Disable the virtual host {{ form.vhost }} ({{ form.server }})? The site stops answering.",
                 "Disable", 360, 130),
        _n("off", "server_call", "satom-webctl: vhost.disable", 360, 230, connection=WEB_CONN,
           operation="vhost.disable", args='{"server": "{{ form.server }}", "name": "{{ form.vhost }}"}',
           save_as="res"),
        _n("show", "output", "Result", 220, 340, value="{{ res }}", title="{{ form.vhost }}",
           view="keyvalue"),
        _n("end", "end", "End", 220, 440),
        _n("failed", "fail", "Failed", 600, 230, message="{{ last_error.message }}"),
    ],
    "edges": [_e("start", "which"), _e("which", "on", "yes"), _e("which", "sure", "no"),
              _e("sure", "off", "yes"), _e("sure", "end", "no"),
              _e("on", "show", "ok"), _e("off", "show", "ok"), _e("on", "failed", "error"),
              _e("off", "failed", "error"), _e("show", "end")],
}

WEB_VHOST_DELETE_GRAPH = _web_call(
    "vhost.delete", '{"server": "{{ form.server }}", "name": "{{ form.vhost }}"}',
    ask=("Delete the virtual host {{ form.vhost }} ({{ form.server }})? The site stops answering.", "Delete"),
    outputs=[{"label": "Result", "params": {"value": "{{ res }}", "title": "{{ form.vhost }}",
                                            "view": "keyvalue"}}])

WEB_VHOST_CREATE_GRAPH = _web_call(
    "vhost.create",
    '{"server": "{{ form.server }}", "name": "{{ form.name }}", "kind": "{{ form.kind }}", '
    '"server_names": "{{ form.server_names.replace(\',\', \' \').split() }}", '
    '"docroot": "{{ form.docroot }}", "https": "{{ form.https }}", "cert": "{{ form.cert }}", '
    '"key": "{{ form.key }}", "php_socket": "{{ form.php_socket }}"}',
    outputs=[{"label": "Result", "params": {"value": "{{ res }}", "title": "{{ form.name }}",
                                            "view": "keyvalue"}}])

WEB_FILES_GRAPH = _web_call(
    "files.list", '{"server": "{{ form.server }}", "name": "{{ form.vhost }}", '
                  '"path": "{{ form.path }}"}',
    outputs=[
        {"label": "Files", "params": {
            "value": "{{ res.entries }}", "title": "{{ form.vhost }}: /{{ res.path }}",
            "view": "table",
            "row_actions": json.dumps([
                {"label": "Open", "app": "ex-web-files", "when": "{{ row.type == 'dir' }}",
                 "inputs": {"server": "{{ form.server }}", "vhost": "{{ form.vhost }}",
                            "path": "{{ (res.path ~ '/' if res.path else '') ~ row.name }}"}},
                {"label": "View", "app": "ex-web-file", "when": "{{ row.type == 'file' }}",
                 "inputs": {"server": "{{ form.server }}", "vhost": "{{ form.vhost }}",
                            "path": "{{ (res.path ~ '/' if res.path else '') ~ row.name }}"}},
                {"label": "Rename", "app": "ex-web-file-rename",
                 "inputs": {"server": "{{ form.server }}", "vhost": "{{ form.vhost }}",
                            "path": "{{ (res.path ~ '/' if res.path else '') ~ row.name }}",
                            "to": "{{ (res.path ~ '/' if res.path else '') ~ row.name }}"}},
                {"label": "Delete", "app": "ex-web-file-delete",
                 "inputs": {"server": "{{ form.server }}", "vhost": "{{ form.vhost }}",
                            "path": "{{ (res.path ~ '/' if res.path else '') ~ row.name }}"}}])}},
        {"label": "Folder", "params": {
            "value": "{{ {'server': form.server, 'vhost': form.vhost, 'path': res.path, "
                     "'parent': (res.path.rsplit('/', 1)[0] if '/' in res.path else ''), "
                     "'docroot': res.docroot, 'truncated': res.truncated, "
                     "'skipped': res.skipped} }}",
            "title": "Folder", "view": "keyvalue"}}])

WEB_FILE_GRAPH = _web_call(
    "files.read", '{"server": "{{ form.server }}", "name": "{{ form.vhost }}", '
                  '"path": "{{ form.path }}", "text": true}',
    outputs=[{"label": "Content", "params": {
                 "value": "{{ res.content if not res.binary else 'Binary file (' ~ res.size ~ "
                          "' bytes): not shown.' }}",
                 "title": "{{ form.path }}", "view": "text"}},
             {"label": "Details", "params": {
                 "value": "{{ {'server': form.server, 'vhost': form.vhost, 'path': form.path, "
                          "'size': res.size, 'sha256': res.sha256, 'binary': res.binary} }}",
                 "title": "Details", "view": "keyvalue"}}])

WEB_FILE_EDIT_GRAPH = _web_call(
    "files.write", '{"server": "{{ form.server }}", "name": "{{ form.vhost }}", '
                   '"path": "{{ form.path }}", "content": "{{ form.content }}", '
                   '"base_sha256": "{{ form.base }}", "create_dirs": true}',
    outputs=[{"label": "Result", "params": {"value": "{{ res }}", "title": "{{ form.path }}",
                                            "view": "keyvalue"}}])

WEB_FILE_RENAME_GRAPH = _web_call(
    "files.rename", '{"server": "{{ form.server }}", "name": "{{ form.vhost }}", '
                    '"path": "{{ form.path }}", "to": "{{ form.to }}"}',
    outputs=[{"label": "Result", "params": {"value": "{{ res }}", "title": "{{ form.to }}",
                                            "view": "keyvalue"}}])

WEB_FILE_DELETE_GRAPH = _web_call(
    "files.delete", '{"server": "{{ form.server }}", "name": "{{ form.vhost }}", '
                    '"path": "{{ form.path }}", "recursive": "{{ form.recursive }}"}',
    ask=("Delete {{ form.path }} of {{ form.vhost }}{{ ' with everything in it' if form.recursive }}?", "Delete"),
    outputs=[{"label": "Result", "params": {"value": "{{ res }}", "title": "{{ form.path }}",
                                            "view": "keyvalue"}}])

WEB_MKDIR_GRAPH = _web_call(
    "files.mkdir", '{"server": "{{ form.server }}", "name": "{{ form.vhost }}", '
                   '"path": "{{ form.path }}"}',
    outputs=[{"label": "Result", "params": {"value": "{{ res }}", "title": "{{ form.path }}",
                                            "view": "keyvalue"}}])

_WEB_EDIT_VHOST_ACTION = {
    "key": "edit", "label": "Edit", "kind": "open_app",
    "params": {"app": "ex-web-vhost-edit",
               "inputs": json.dumps({"server": "{{ outputs[1].value.server }}",
                                     "vhost": "{{ outputs[1].value.vhost }}",
                                     "content": "{{ outputs[0].value }}",
                                     "base": "{{ outputs[1].value.sha256 }}"})}}
_WEB_EDIT_FILE_ACTION = {
    "key": "edit", "label": "Edit", "kind": "open_app",
    "params": {"app": "ex-web-file-edit",
               "inputs": json.dumps({"server": "{{ outputs[1].value.server }}",
                                     "vhost": "{{ outputs[1].value.vhost }}",
                                     "path": "{{ outputs[1].value.path }}",
                                     "content": "{{ outputs[0].value }}",
                                     "base": "{{ outputs[1].value.sha256 }}"})}}
_WEB_FOLDER = "{{ outputs[1].value.path ~ '/' if outputs[1].value.path else '' }}"
_WEB_FILES_ACTIONS = [
    {"key": "up", "label": "Up one folder", "kind": "open_app",
     "params": {"app": "ex-web-files",
                "inputs": json.dumps({"server": "{{ outputs[1].value.server }}",
                                      "vhost": "{{ outputs[1].value.vhost }}",
                                      "path": "{{ outputs[1].value.parent }}"})}},
    {"key": "new_file", "label": "New file", "kind": "open_app",
     "params": {"app": "ex-web-file-edit",
                "inputs": json.dumps({"server": "{{ outputs[1].value.server }}",
                                      "vhost": "{{ outputs[1].value.vhost }}",
                                      "path": _WEB_FOLDER + "new.html", "content": "",
                                      "base": ""})}},
    {"key": "new_folder", "label": "New folder", "kind": "open_app",
     "params": {"app": "ex-web-mkdir",
                "inputs": json.dumps({"server": "{{ outputs[1].value.server }}",
                                      "vhost": "{{ outputs[1].value.vhost }}",
                                      "path": _WEB_FOLDER + "new-folder"})}},
]


def _web_app(slug, name, icon, fields, graph, description, actions=None):
    return {"slug": slug, "name": name, "icon": icon, "fields": fields, "graph": graph,
            # Not published at install: publishing needs the connection's key,
            # which only exists once the setup below is done.
            "actions": actions or [], "publish": False, "description": description}


WEB_APPS = [
    _web_app("ex-web-hosts", "Web hosts (example)", "bi-hdd-network", [], WEB_HOSTS_GRAPH,
             "The nginx and Apache virtual hosts of the server, with buttons to open their "
             "files and configuration, enable, disable or delete them.",
             [{"key": "new", "label": "New virtual host", "kind": "open_app",
               "params": {"app": "ex-web-vhost-create", "inputs": "{}"}}]),
    _web_app("ex-web-vhost", "Virtual host configuration (example)", "bi-file-earmark-code",
             [_WEB_SERVER_FIELD, _WEB_VHOST_FIELD], WEB_VHOST_GRAPH,
             "The configuration file of one virtual host.", [_WEB_EDIT_VHOST_ACTION]),
    _web_app("ex-web-vhost-edit", "Edit virtual host (example)", "bi-pencil-square",
             [_WEB_SERVER_FIELD, _WEB_VHOST_FIELD,
              {"name": "content", "label": "Configuration", "type": "textarea", "required": True},
              {"name": "base", "label": "Read as (sha256; empty = do not check)", "type": "text"}],
             WEB_VHOST_EDIT_GRAPH,
             "Saves a virtual host file: backup, then the server's own configuration test; a "
             "failing test restores the previous file and nothing is reloaded."),
    _web_app("ex-web-vhost-toggle", "Enable or disable a virtual host (example)", "bi-toggle-on",
             [_WEB_SERVER_FIELD, _WEB_VHOST_FIELD,
              {"name": "action", "label": "Action", "type": "select",
               "options": ["enable", "disable"], "default": "enable", "required": True}],
             WEB_VHOST_TOGGLE_GRAPH, "Enables or disables a virtual host, tested and reloaded."),
    _web_app("ex-web-vhost-delete", "Delete a virtual host (example)", "bi-trash",
             [_WEB_SERVER_FIELD, _WEB_VHOST_FIELD], WEB_VHOST_DELETE_GRAPH,
             "Deletes a virtual host file (a backup is kept on the server); its document root "
             "is not touched."),
    _web_app("ex-web-vhost-create", "New virtual host (example)", "bi-plus-square",
             [_WEB_SERVER_FIELD,
              {"name": "name", "label": "File name", "type": "text", "required": True},
              {"name": "kind", "label": "Kind", "type": "select", "options": ["static", "php"],
               "default": "static", "required": True},
              {"name": "server_names", "label": "Host names (comma separated)", "type": "text",
               "required": True},
              {"name": "docroot", "label": "Document root", "type": "text",
               "default": "/var/www/", "required": True},
              {"name": "https", "label": "HTTPS (HTTP redirects to it)", "type": "checkbox"},
              {"name": "cert", "label": "Certificate file (HTTPS)", "type": "text"},
              {"name": "key", "label": "Key file (HTTPS)", "type": "text"},
              {"name": "php_socket", "label": "PHP-FPM socket (PHP)", "type": "text",
               "default": "/run/php/php-fpm.sock"}],
             WEB_VHOST_CREATE_GRAPH,
             "Creates a virtual host from a template inside the managed roots, enables it, "
             "tests and reloads -- or removes it again when the test fails."),
    _web_app("ex-web-files", "Files of a virtual host (example)", "bi-folder2-open",
             [_WEB_SERVER_FIELD, _WEB_VHOST_FIELD, _WEB_PATH_FIELD], WEB_FILES_GRAPH,
             "Browse the document root of a virtual host.", _WEB_FILES_ACTIONS),
    _web_app("ex-web-file", "View a file (example)", "bi-file-earmark-text",
             [_WEB_SERVER_FIELD, _WEB_VHOST_FIELD, dict(_WEB_PATH_FIELD, required=True)],
             WEB_FILE_GRAPH, "One file of a document root, as text.",
             [_WEB_EDIT_FILE_ACTION,
              {"key": "copy", "label": "Copy", "kind": "copy",
               "params": {"format": "text", "value": "{{ outputs[0].value }}"}}]),
    _web_app("ex-web-file-edit", "Edit or create a file (example)", "bi-pencil",
             [_WEB_SERVER_FIELD, _WEB_VHOST_FIELD, dict(_WEB_PATH_FIELD, required=True),
              {"name": "content", "label": "Content", "type": "textarea"},
              {"name": "base", "label": "Read as (sha256; empty = new file or do not check)",
               "type": "text"}],
             WEB_FILE_EDIT_GRAPH,
             "Saves a text file in the document root (the previous version is backed up on "
             "the server). A file changed by someone else since it was read is refused."),
    _web_app("ex-web-file-rename", "Rename or move a file (example)", "bi-input-cursor-text",
             [_WEB_SERVER_FIELD, _WEB_VHOST_FIELD, dict(_WEB_PATH_FIELD, required=True),
              {"name": "to", "label": "New path", "type": "text", "required": True}],
             WEB_FILE_RENAME_GRAPH, "Renames or moves a file or folder inside the document root."),
    _web_app("ex-web-file-delete", "Delete a file or folder (example)", "bi-trash3",
             [_WEB_SERVER_FIELD, _WEB_VHOST_FIELD, dict(_WEB_PATH_FIELD, required=True),
              {"name": "recursive", "label": "A folder with everything in it", "type": "checkbox"}],
             WEB_FILE_DELETE_GRAPH,
             "Deletes a file or folder of the document root; a backup is kept on the server."),
    _web_app("ex-web-mkdir", "New folder (example)", "bi-folder-plus",
             [_WEB_SERVER_FIELD, _WEB_VHOST_FIELD, dict(_WEB_PATH_FIELD, required=True)],
             WEB_MKDIR_GRAPH, "Creates a folder in the document root."),
]

# --------------------------------------------------------------------------- #
#  web hosts: certificates and the one-page panel (operator, 2026-11-05:       #
#  "a simple cPanel ... where I can also manage the certificate")              #
# --------------------------------------------------------------------------- #
_WEB_CERT_NAME = {"name": "name", "label": "Certificate name", "type": "text", "required": True,
                  "help": "A folder name on the server: lowercase letters, digits, . _ -"}
_WEB_PROVIDER = {"name": "provider", "label": "Signed by (Certificate Manager provider)",
                 "type": "satom_select", "source": "cert_providers"}
_WEB_HOW = {"name": "how", "label": "Then", "type": "select", "required": True,
            "options": ["sign and install", "only make the request"],
            "default": "sign and install"}
_WEB_KEY_TYPE = {"name": "key_type", "label": "Key type", "type": "select", "required": True,
                 "options": ["ec256", "ec384", "rsa2048", "rsa4096"], "default": "ec256"}

_WEB_SITE_ACTIONS = [
    {"label": "Files", "app": "ex-web-files", "when": "{{ row.managed_root }}",
     "inputs": {"server": "{{ row.server }}", "vhost": "{{ row.name }}", "path": ""}},
    {"label": "Configuration", "app": "ex-web-vhost",
     "inputs": {"server": "{{ row.server }}", "vhost": "{{ row.name }}"}},
    {"label": "Certificate", "app": "ex-web-cert-assign", "when": "{{ row.ssl }}",
     "inputs": {"server": "{{ row.server }}", "vhost": "{{ row.name }}", "cert": ""}},
    {"label": "Disable", "app": "ex-web-vhost-toggle", "when": "{{ row.enabled }}",
     "inputs": {"server": "{{ row.server }}", "vhost": "{{ row.name }}", "action": "disable"}},
    {"label": "Enable", "app": "ex-web-vhost-toggle", "when": "{{ not row.enabled }}",
     "inputs": {"server": "{{ row.server }}", "vhost": "{{ row.name }}", "action": "enable"}},
    {"label": "Delete", "app": "ex-web-vhost-delete",
     "inputs": {"server": "{{ row.server }}", "vhost": "{{ row.name }}"}}]
_WEB_CERT_ACTIONS = [
    {"label": "View", "app": "ex-web-cert",
     "inputs": {"name": "{{ row.name }}", "path": "{{ '' if row.managed else row.path }}"}},
    {"label": "Install", "app": "ex-web-cert-install", "when": "{{ row.managed and row.pending }}",
     "inputs": {"name": "{{ row.name }}", "certificate": ""}},
    {"label": "Renew", "app": "ex-web-cert-request",
     "when": "{{ row.managed and row.status in ('valid', 'expiring', 'expired') }}",
     "inputs": {"name": "{{ row.name }}", "common_name": "{{ row.subject }}",
                "sans": "{{ row.sans | join(', ') }}"}},
    {"label": "Use on a site", "app": "ex-web-cert-assign",
     "when": "{{ row.managed and row.status in ('valid', 'expiring') }}",
     "inputs": {"server": "nginx", "vhost": "", "cert": "{{ row.name }}"}},
    {"label": "Delete", "app": "ex-web-cert-delete",
     "when": "{{ row.managed and not row.used_by }}", "inputs": {"name": "{{ row.name }}"}}]
_WEB_CERT_COLUMNS = ("name=Name, subject=Common name, sans=Names, issuer=Issuer, "
                     "days_left=Days left, status=Status, used_by.vhost=Used by, "
                     "managed=Managed by SATOM, path=File")


def _web_fail_edges(keys):
    return [_e(k, "failed", "error") for k in keys]


WEB_PANEL_GRAPH = {
    "nodes": [
        _n("start", "start", "Start", 80, 30),
        _n("info", "server_call", "satom-webctl: info", 80, 120, connection=WEB_CONN,
           operation="info", args="{}", save_as="info"),
        _n("vh", "server_call", "satom-webctl: vhosts.list", 80, 210, connection=WEB_CONN,
           operation="vhosts.list", args="{}", save_as="vh"),
        _n("ct", "server_call", "satom-webctl: certs.list", 80, 300, connection=WEB_CONN,
           operation="certs.list", args="{}", save_as="ct"),
        _n("sites", "output", "Sites", 80, 390, value="{{ vh.vhosts }}", title="Sites",
           view="table", row_actions=json.dumps(_WEB_SITE_ACTIONS),
           columns="name=Site, server=Server, server_names=Host names, enabled=Enabled, "
                   "ssl=HTTPS, docroots=Document root"),
        _n("due", "output", "Needs attention", 80, 480,
           value="{{ ct.certs | selectattr('status', 'in', ['expiring', 'expired']) "
                 "| selectattr('used_by') | list }}",
           title="Certificates that expire within {{ ct.expiring_days }} days", view="table",
           row_actions=json.dumps(_WEB_CERT_ACTIONS), columns=_WEB_CERT_COLUMNS),
        _n("certs", "output", "Certificates", 80, 570, value="{{ ct.certs }}",
           title="Certificates", view="table", row_actions=json.dumps(_WEB_CERT_ACTIONS),
           columns=_WEB_CERT_COLUMNS),
        _n("server", "output", "Server", 80, 660,
           value="{{ {'satom-webctl': info.version, 'web servers': info.servers.keys() "
                 "| join(', '), 'managed roots': info.roots | join(', '), "
                 "'read-only': info.read_only, 'certificates folder': "
                 "info.cert_dir | default(''), 'certificates ready': "
                 "info.certs_ready | default(false), 'openssl': info.openssl | default('')} }}",
           title="Server", view="keyvalue"),
        _n("end", "end", "End", 80, 750),
        _n("failed", "fail", "Failed", 360, 210, message="{{ last_error.message }}"),
    ],
    "edges": [_e("start", "info"), _e("info", "vh", "ok"), _e("vh", "ct", "ok"),
              _e("ct", "sites", "ok"), _e("sites", "due"), _e("due", "certs"),
              _e("certs", "server"), _e("server", "end")] + _web_fail_edges(("info", "vh", "ct")),
}


def _block(typ, **props):
    return {"type": typ, "props": props}


WEB_PANEL_DESIGN = {
    "theme": {},
    "page": [_block("description"),
             _block("run_button", label="Refresh", icon="bi-arrow-clockwise", auto=True),
             _block("result", placeholder="Reading the server…")],
    "result": [
        _block("status"),
        {"type": "row", "props": {"gap": "md"}, "columns": [
            {"w": 4, "children": [_block("stat", key="sites", label="Sites", icon="bi-globe2")]},
            {"w": 4, "children": [_block("stat", key="certs", label="Certificates",
                                         icon="bi-shield-lock")]},
            {"w": 4, "children": [_block("stat", key="due", label="Need attention",
                                         icon="bi-exclamation-triangle")]}]},
        _block("actions"),
        {"type": "tabs", "props": {}, "tabs": [
            {"label": "Sites", "children": [_block("output", key="sites", bare=True)]},
            {"label": "Certificates", "children": [_block("output", key="due"),
                                                   _block("output", key="certs")]},
            {"label": "Server", "children": [_block("output", key="server")]}]},
        _block("outputs"),
        _block("steps")],
}

WEB_CERT_GRAPH = _web_call(
    "cert.get", '{"name": "{{ form.name }}", "path": "{{ form.path }}"}',
    outputs=[
        {"label": "Details", "params": {
            "value": "{{ {'name': res.name or '(not managed by SATOM)', 'status': res.status, "
                     "'common name': res.subject, 'names': res.sans | join(', '), "
                     "'issuer': res.issuer, 'days left': res.days_left, "
                     "'self-signed': res.self_signed, 'key matches': "
                     "res.key_matches | default('unknown'), 'chain': res.chain_length, "
                     "'SHA-256': res.sha256, 'file': res.path, 'used by': "
                     "res.used_by | map(attribute='vhost') | join(', '), "
                     "'request waiting': res.pending} }}",
            "title": "{{ res.name or res.path }}", "view": "keyvalue"}},
        {"label": "Certificate", "params": {
            "value": "{{ res.certificate or '(no certificate installed yet)' }}",
            "title": "Certificate and chain (public)", "view": "text"}},
        {"label": "Request", "params": {
            "value": "{{ res.csr or '(no request waiting)' }}",
            "title": "Request waiting for a certificate (CSR)", "view": "text"}}])

WEB_CERT_REQUEST_GRAPH = {
    "nodes": [
        _n("start", "start", "Start", 80, 30),
        _n("csr", "server_call", "satom-webctl: cert.csr (the key is made on the server)", 80, 120,
           connection=WEB_CONN, operation="cert.csr",
           args='{"name": "{{ form.name }}", "common_name": "{{ form.common_name }}", '
                '"sans": "{{ form.sans.replace(\',\', \' \').split() }}", '
                '"key_type": "{{ form.key_type }}"}', save_as="req"),
        _n("which", "decision", "Sign it now?", 80, 210, left="{{ form.how }}", op="equals",
           right="sign and install"),
        _n("sign", "cert_sign", "Sign with the provider", 80, 300, csr="{{ req.csr }}",
           provider="{{ form.provider }}", cert_class="server", save_as="signed"),
        _n("inst", "server_call", "satom-webctl: cert.install", 80, 390, connection=WEB_CONN,
           operation="cert.install",
           args='{"name": "{{ form.name }}", "certificate": "{{ signed.certificate }}"}',
           save_as="inst"),
        _n("done", "output", "Installed", 80, 480,
           value="{{ {'certificate': inst.name, 'renewal': inst.renewal, 'installed': "
                 "inst.installed, 'common name': inst.subject, 'issuer': signed.issuer, "
                 "'provider': signed.provider, 'days left': inst.days_left, "
                 "'sites reloaded': inst.reloaded | join(', ') or 'none (assign it to a site)', "
                 "'restored': inst.restored | default(false), 'test output': "
                 "inst.test_output | default('')} }}",
           title="{{ form.name }}", view="keyvalue"),
        _n("manual", "output", "Request", 360, 300, value="{{ req.csr }}",
           title="Have this request signed, then Install the certificate", view="text"),
        _n("end", "end", "End", 220, 570),
        _n("failed", "fail", "Failed", 600, 300, message="{{ last_error.message }}"),
    ],
    "edges": [_e("start", "csr"), _e("csr", "which", "ok"), _e("which", "sign", "yes"),
              _e("which", "manual", "no"), _e("sign", "inst", "ok"), _e("inst", "done", "ok"),
              _e("done", "end"), _e("manual", "end")] + _web_fail_edges(("csr", "sign", "inst")),
}

WEB_CERT_INSTALL_GRAPH = _web_call(
    "cert.install", '{"name": "{{ form.name }}", "certificate": "{{ form.certificate }}"}',
    outputs=[{"label": "Result", "params": {"value": "{{ res }}", "title": "{{ form.name }}",
                                            "view": "keyvalue"}}])

WEB_CERT_ASSIGN_GRAPH = _web_call(
    "cert.assign", '{"server": "{{ form.server }}", "name": "{{ form.vhost }}", '
                   '"cert": "{{ form.cert }}"}',
    outputs=[{"label": "Result", "params": {"value": "{{ res }}",
                                            "title": "{{ form.vhost }} uses {{ form.cert }}",
                                            "view": "keyvalue"}}])

WEB_CERT_DELETE_GRAPH = _web_call(
    "cert.delete", '{"name": "{{ form.name }}"}',
    ask=("Delete the certificate {{ form.name }} from the server?", "Delete"),
    outputs=[{"label": "Result", "params": {"value": "{{ res }}", "title": "{{ form.name }}",
                                            "view": "keyvalue"}}])

_WEB_OPEN = lambda app, inputs: {"kind": "open_app", "params": {  # noqa: E731
    "app": app, "inputs": json.dumps(inputs)}}

WEB_APPS += [
    dict(_web_app("ex-web-panel", "Web hosting panel (example)", "bi-speedometer2", [],
                  WEB_PANEL_GRAPH,
                  "The whole server on one page: its sites (files, configuration, certificate, "
                  "enable, disable, delete), its certificates (view, renew, install, use on a "
                  "site, delete -- the ones about to expire first) and what satom-webctl "
                  "reports. It only reads; every button opens the app that does the change.",
                  [dict(_WEB_OPEN("ex-web-vhost-create", {}), key="new_site",
                        label="New site"),
                   dict(_WEB_OPEN("ex-web-cert-request", {}), key="new_cert",
                        label="New certificate")]),
         design=WEB_PANEL_DESIGN),
    _web_app("ex-web-cert", "Certificate (example)", "bi-shield-check",
             [dict(_WEB_CERT_NAME, required=False),
              {"name": "path", "label": "Or the file a site uses", "type": "text"}],
             WEB_CERT_GRAPH,
             "One certificate of the server: what it says, the certificate and chain, and the "
             "request waiting for a certificate. Never its private key.",
             [dict(_WEB_OPEN("ex-web-cert-install", {
                 "name": "{{ outputs[0].value.name }}", "certificate": ""}),
                 key="install", label="Install a certificate"),
              dict(_WEB_OPEN("ex-web-cert-request", {"name": "{{ outputs[0].value.name }}"}),
                   key="renew", label="Renew")]),
    _web_app("ex-web-cert-request", "Request or renew a certificate (example)",
             "bi-shield-plus",
             [_WEB_CERT_NAME,
              {"name": "common_name", "label": "Common name", "type": "text", "required": True,
               "help": "e.g. shop.example.com"},
              {"name": "sans", "label": "More names (comma separated)", "type": "text"},
              _WEB_KEY_TYPE, _WEB_HOW, _WEB_PROVIDER],
             WEB_CERT_REQUEST_GRAPH,
             "The server makes a new private key and its request (the key never leaves it); "
             "a Certificate Manager provider (the internal CA or ACME) signs the request and "
             "the certificate is installed, the sites that use it reloaded. On a certificate "
             "that already exists this is the renewal: the sites keep the old one until the "
             "new one is installed. 'Only make the request' shows it, to sign elsewhere."),
    _web_app("ex-web-cert-install", "Install a certificate (example)", "bi-shield-check",
             [_WEB_CERT_NAME,
              {"name": "certificate", "label": "Certificate and chain (PEM)", "type": "textarea",
               "required": True}],
             WEB_CERT_INSTALL_GRAPH,
             "Install the certificate issued for the server's request. A private key is "
             "refused, and so is a certificate for another key or an expired one; the sites "
             "that use it are tested and reloaded, or left as they were."),
    _web_app("ex-web-cert-assign", "Use a certificate on a site (example)", "bi-link-45deg",
             [_WEB_SERVER_FIELD, _WEB_VHOST_FIELD,
              {"name": "cert", "label": "Certificate name", "type": "text", "required": True}],
             WEB_CERT_ASSIGN_GRAPH,
             "Point a site's certificate and key lines at a certificate SATOM manages: "
             "backup, test, reload -- or the old file back."),
    _web_app("ex-web-cert-delete", "Delete a certificate (example)", "bi-shield-x",
             [_WEB_CERT_NAME], WEB_CERT_DELETE_GRAPH,
             "Delete a certificate no site uses (a backup is kept on the server)."),
]


WEB_BUNDLE = {
    "key": "web-hosts",
    "title": "Web hosts: nginx / Apache virtual hosts and their files",
    "summary": "A server connection to a Linux web server prepared with satom-webctl, and "
               "eighteen apps that chain into each other: a one-page panel of the whole "
               "server, the virtual hosts and their configuration (view, edit, enable, "
               "disable, create, delete), the files of each document root (browse, view, "
               "edit, create, rename, delete) and the server's certificates (request, sign "
               "with a Certificate Manager provider, install, renew, use on a site, delete -- "
               "the private key is made on the server and never leaves it). The key opens no "
               "shell on the server; writes need Allow writes on the connection.",
    "connections": [WEB_CONNECTION], "stores": [], "scripts": [], "apps": WEB_APPS,
    # Filed under one menu group, in the Linux ADOM when this console has one
    # (operator, 2026-11-05); every ADOM otherwise.
    "group": "Web hosts", "adoms": ["linux"],
    "setup": ["Open the connection ex-web-server: enter your server, Generate key, download "
              "satom-webctl and run the installer it shows on the server (as root, once).",
              "Fetch and trust the host key (compare its fingerprint with the server), then "
              "Test. Tick Allow writes when the apps may change the server.",
              "Publish the eighteen apps (each app > Publish): a row button only opens an app "
              "that is published. Then open Plugins > Web hosts > Web hosting panel (example) in the "
              "Linux ADOM (in every ADOM when there is no Linux ADOM). To "
              "let other users run them, open each app > Settings and pick users or groups."]}

BUNDLES.append(WEB_BUNDLE)


def _lb_members_code() -> str:
    """The developer kit's example, as a template of this server."""
    from .script_library import KIT_EXAMPLE
    return (KIT_EXAMPLE.replace('"lb-members-owner"', '"ex-lb-members-owner"')
            .replace('"cmdb"', '"%s"' % CMDB_CONN)
            .replace('"LB members and their owner"', '"LB members and their owner (example)"'))


CMDB_CONN = "ex-cmdb"
CMDB_CONNECTION = {
    "slug": CMDB_CONN, "name": "CMDB REST API (example)", "kind": "http",
    "form": {"base_url": "https://cmdb.example.com/api", "auth": "none", "timeout": 15,
             "verify_tls": True,
             "description": "Example, a placeholder. Point it at your CMDB (any API that "
                            "answers GET /hosts/<host name> with {\"owner\": ...}) and set "
                            "its authentication; the script holds no credential."}}
BUNDLES.append(
    {"key": "lb-members",
     "title": "Code-first script: LB members and their owner",
     "summary": "One file says everything: the SATOM block in main.py is the form, the "
                "connection and the SATOM data (satom.lb_lookup, satom.dns_lookup) -- "
                "saving the code sets them. It reads SATOM's LB cache for a name, lists the "
                "pool members, names them (PTR) and can ask a CMDB about each. The same file "
                "is the developer kit's example (Plugin Studio > Apps > Developer kit).",
     "connections": [CMDB_CONNECTION], "stores": [],
     "scripts": [{"slug": "ex-lb-members-owner", "name": "LB members and their owner (example)",
                  "description": "LB cache -> pool members -> PTR names -> CMDB owner.",
                  "fields": [], "connections": [CMDB_CONN], "network": "none",
                  "timeout": 120, "code": _lb_members_code()}],
     "apps": [],
     "setup": ["Run it as it is: the LB cache and SATOM's DNS resolvers answer at once "
               "(the person who runs it needs the network.view permission).",
               "To ask a CMDB too: open the connection ex-cmdb, set its base URL and "
               "authentication, then tick \"Ask the CMDB about each member\"."]})
BUNDLE_KEYS = tuple(b["key"] for b in BUNDLES)


class ExampleError(ValueError):
    pass


def bundle(key: str) -> dict:
    for b in BUNDLES:
        if b["key"] == key:
            return b
    raise ExampleError("no example %r" % key)


def _cr_key() -> str:
    """A change type that applies to FortiGates -- a policy one if there is
    one -- for the "ask for this access" action; '' = leave the action out."""
    try:
        from ..views.change_requests import cr_type_entries
        entries = [e for e in cr_type_entries() if "fortigate" in (e.get("products") or [])]
    except Exception:  # noqa: BLE001
        return ""
    pol = [e for e in entries if "policy" in e["key"]]
    return (pol or entries or [{}])[0].get("key", "")


# --------------------------------------------------------------------------- #
#  state, install, remove                                                      #
# --------------------------------------------------------------------------- #
def _exists(kind: str, slug: str) -> bool:
    if kind == "connection":
        from . import studio_connections as SC
        return SC.get(slug) is not None
    if kind == "store":
        from . import studio_store as SS
        return SS.get(slug) is not None
    if kind == "script":
        from . import script_library as SL
        try:
            return bool(SL.get(slug))
        except SL.ScriptError:
            return False
    from . import studio_apps as SA
    return SA.get(slug) is not None


def objects(b: dict) -> list[tuple[str, str, str]]:
    """``[(kind, slug, name)]`` of a bundle, in install order."""
    out = [("connection", c["slug"], c["name"]) for c in b["connections"]]
    out += [("store", s["slug"], s["name"]) for s in b["stores"]]
    out += [("script", s["slug"], s["name"]) for s in b["scripts"]]
    out += [("app", a["slug"], a["name"]) for a in b["apps"]]
    return out


def status() -> list[dict]:
    """Every bundle with, for each object, whether it is installed."""
    out = []
    for b in BUNDLES:
        objs = [{"kind": k, "slug": s, "name": n, "installed": _exists(k, s)}
                for k, s, n in objects(b)]
        out.append({**{k: b[k] for k in ("key", "title", "summary", "setup")},
                    "objects": objs, "installed": all(o["installed"] for o in objs),
                    "partly": any(o["installed"] for o in objs),
                    "code": [{"slug": s["slug"], "code": s["code"]} for s in b["scripts"]]})
    return out


def install(key: str, by: str) -> dict:
    """Create the missing objects of bundle *key*. ``{"created": [...],
    "kept": [...]}`` -- an existing object is kept as it is."""
    from . import script_library as SL
    from . import studio_apps as SA
    from . import studio_connections as SC
    from . import studio_store as SS
    from ..extensions import db
    b = bundle(key)
    created, kept = [], []
    for c in b["connections"]:
        if SC.get(c["slug"]) is not None:
            kept.append(c["slug"])
            continue
        conn = SC.create(c["slug"], c["name"], c["kind"], by)
        SC.save(conn, dict(c["form"], name=c["name"]), by)
        created.append(c["slug"])
    for s in b["stores"]:
        if SS.get(s["slug"]) is not None:
            kept.append(s["slug"])
            continue
        st = SS.create(s["slug"], s["name"], by)
        SS.save_schema(st, s["name"], s["description"], s["columns"], by)
        SS.insert_many(st, s.get("rows") or [], by)
        created.append(s["slug"])
    for s in b["scripts"]:
        if _exists("script", s["slug"]):
            kept.append(s["slug"])
            continue
        SL.create(s["slug"], s["name"], by)
        SL.save_draft(s["slug"], {SL.ENTRY: s["code"]},
                      {"name": s["name"], "description": s["description"],
                       "fields": s["fields"], "network": s["network"],
                       "timeout": s["timeout"], "connections": s["connections"]},
                      by, note="installed from Python Studio > Examples")
        SL.publish(s["slug"], "example, as installed", by)
        created.append(s["slug"])
    # Every new app exists before any of them is saved: an action or a row
    # button may open another app of the bundle, and an action naming an
    # app that does not exist yet does not validate.
    new = []
    for a in b["apps"]:
        if SA.get(a["slug"]) is not None:
            kept.append(a["slug"])
            continue
        new.append((a, SA.create(a["slug"], a["name"], by)))
    from ..branding import PRODUCTS
    adoms = [k for k in b.get("adoms") or () if k in PRODUCTS] or ["*"]
    for a, app in new:
        actions = _fgt_actions(_cr_key()) if a["actions"] == "fortigate" else a["actions"]
        probs = SA.save_draft(app, fields=a["fields"], graph=a["graph"], actions=actions,
                              design=a.get("design"), by=by)
        if probs:
            db.session.rollback()
            raise ExampleError("example app %s does not validate: %s"
                               % (a["slug"], "; ".join(probs)))
        SA.save_settings(app, {"name": a["name"], "description": a["description"],
                               "icon": a["icon"], "adoms": adoms, "group": b.get("group") or "",
                               "access": {"users": [], "groups": []}}, list(PRODUCTS), by)
        if a.get("publish"):
            SA.publish(app, "example, as installed", by)
        created.append(a["slug"])
    return {"created": created, "kept": kept}


#: (kind, slug) of every object an example installs. These are the
#: TEMPLATES: they can be edited, disabled, reset and downloaded, never
#: deleted (operator, 2026-10-23) -- the Examples pane lost its Remove button
#: and every delete route asks is_template first.
TEMPLATE_OBJECTS = frozenset((k, s) for b in BUNDLES for k, s, _n in objects(b))


def is_template(kind: str, slug: str) -> bool:
    return (kind, slug) in TEMPLATE_OBJECTS
