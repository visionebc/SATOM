"""Build the SATOM architecture diagrams as Graphviz DOT from the measured import graph.

usage: python3 -I gen_dot.py graph.json OUTDIR
Writes runtime.dot, code-layers.dot, code-domains.dot, code-dsm.svg and stats.json.
Edges and counts are measured (AST of app/ + deploy/satom_cli); the grouping of
services/ into domains is editorial (filename prefix -> NAF block), see DOMAINS.
"""
import collections
import json
import math
import os
import sys

g = json.load(open(sys.argv[1]))
out = sys.argv[2]
nodes, edges = g["nodes"], g["edges"]

FONT = "Helvetica"
INK, MUTED, LINE = "#0F172A", "#475569", "#94A3B8"
# (stroke, fill) per layer; light product theme, accent = SATOM Aurora #0A3F9F
PAL = {
    "entry": ("#0A3F9F", "#E8EEF9"), "factory": ("#0A3F9F", "#E8EEF9"),
    "presentation": ("#2563EB", "#EFF4FF"), "auth": ("#2563EB", "#EFF4FF"),
    "services": ("#4338CA", "#EEF0FF"), "clients": ("#B45309", "#FFF6E8"),
    "registry": ("#B45309", "#FFF6E8"), "models": ("#0F766E", "#E6F5F3"),
    "core": ("#475569", "#F1F5F9"), "observability_lab": ("#7C3AED", "#F5F0FF"),
    "vendor": ("#475569", "#F1F5F9"), "cli": ("#0A3F9F", "#E8EEF9"),
    "store": ("#0F766E", "#E6F5F3"), "ext": ("#B45309", "#FFF6E8"),
    "runner": ("#7C3AED", "#F5F0FF"), "warn": ("#DC2626", "#FEF2F2"),
}


def layer(m):
    p = m.split(".")
    if m in ("wsgi", "app.scheduler_runtime", "app.reconciler_runtime"):
        return "entry"
    if p[0] == "deploy":
        return "cli"
    if m == "app":
        return "factory"
    if p[1] == "auth":
        return "auth"
    if p[1] in ("views", "api_v1", "api"):
        return "presentation"
    if p[1] in ("services", "clients", "registry", "observability_lab", "vendor"):
        return p[1]
    if p[1].startswith("models"):
        return "models"
    return "core"


# editorial: services/ filename prefix -> domain (NAF block vocabulary of docs/naf-alignment.md)
DOMAINS = {
    "Plugin Studio & Script Library": "studio plugin script library sandbox lua builder package apps code hook dataset field integration py doc app",
    "Diagrams & Architecture": "diagram_engine diagram drawio netarch concept structure route reach txn net interface inventory fleet infra",
    "Device knowledge (API/GUI registry)": "api apilib gui schema schema_adapters registry not product adom version build feature datasheets knowledge fortiweb fwb fgt fac faz adc header object objform section appids classification translator",
    "Device access (read/write paths)": "read write ssh cli http conn session cache lock bulk",
    "Collector & Monitoring": "device deep metrics snmp syslog logcollect log rediscovery discovery monitor monitoring service observatory capacity thresholds absence dashboard analysis attack fp packet tracker inspector hardware software diag",
    "Source of Truth & history": "sot config drift artifact backup git change report xlsx pdf csv recovery prefixed ref",
    "Intent (templates, baselines, WAF)": "template templates baselines exception wpp wp signature waf intent naming rules regex",
    "Executor (provisioning & changes)": "policy clone provision provisioning prep mass deploy flash upgrade firmware spo server cert acme hsts trust ha cluster pool load line delete vm container hypervisors wsm webhost hostguard host dns dns_providers netbox directory backend url link web",
    "Orchestrator & Alerting": "scheduled scheduler jobs job trigger automation cr calendar incidents notification notifications alert alerts email bug",
    "Sentinel & AI (Scout, Advisor)": "sentinel scout advisor ai privacy",
}
PREFIX_DOMAIN = {p: d for d, ps in DOMAINS.items() for p in ps.split()}
PLATFORM = "Platform (settings, security, update)"


def domain(m):
    p = m.split(".")
    if len(p) < 3:
        return PLATFORM
    key = p[2] if len(p) > 3 else p[2]
    if key in PREFIX_DOMAIN:
        return PREFIX_DOMAIN[key]
    return PREFIX_DOMAIN.get(p[2].split("_")[0], PLATFORM)


L = {m: layer(m) for m in nodes}
stats = collections.defaultdict(lambda: [0, 0])
for m, n in nodes.items():
    stats[L[m]][0] += 1
    stats[L[m]][1] += n
lay_edges = collections.Counter((L[a], L[b]) for a, b, _ in edges if L[a] != L[b])
lazy_share = 1 - sum(1 for e in edges if e[2]) / len(edges)

D = {m: domain(m) for m in nodes if L[m] == "services"}
dstats = collections.defaultdict(lambda: [0, 0])
for m, d in D.items():
    dstats[d][0] += 1
    dstats[d][1] += nodes[m]
dom_edges = collections.Counter()
for a, b, _ in edges:
    ka = D.get(a) or (L[a] if L[a] != "services" else None)
    kb = D.get(b) or (L[b] if L[b] != "services" else None)
    if ka and kb and ka != kb and (a in D or b in D):
        dom_edges[(ka, kb)] += 1
fanin = collections.Counter(b for a, b, _ in edges)


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def box(title, lines=(), kind="core", width=None):
    stroke, fill = PAL[kind]
    rows = '<TR><TD ALIGN="LEFT"><FONT POINT-SIZE="13" COLOR="%s"><B>%s</B></FONT></TD></TR>' % (INK, esc(title))
    for ln in lines:
        rows += '<TR><TD ALIGN="LEFT"><FONT POINT-SIZE="10" COLOR="%s">%s</FONT></TD></TR>' % (MUTED, esc(ln))
    w = ' WIDTH="%d"' % width if width else ""
    return ('label=<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="1" CELLPADDING="1"%s>%s</TABLE>>, '
            'color="%s", fillcolor="%s"' % (w, rows, stroke, fill))


HEAD = """digraph G {
  graph [fontname="%s", fontsize=12, bgcolor="white", pad=0.35, nodesep=0.35, ranksep=0.55,
         splines=%s, rankdir=%s, newrank=true, label=<%s>, labelloc=t, labeljust=l, fontcolor="%s"];
  node  [fontname="%s", shape=box, style="rounded,filled", penwidth=1.4, margin="0.16,0.08"];
  edge  [fontname="%s", fontsize=9, color="%s", arrowsize=0.7, penwidth=1.1, fontcolor="%s"];
"""


def head(title, sub, rankdir="TB", splines="spline"):
    lab = '<FONT POINT-SIZE="20"><B>%s</B></FONT><BR ALIGN="LEFT"/> <BR ALIGN="LEFT"/><FONT POINT-SIZE="11" COLOR="%s">%s</FONT><BR ALIGN="LEFT"/> <BR ALIGN="LEFT"/>' % (
        esc(title), MUTED, esc(sub))
    return HEAD % (FONT, splines, rankdir, lab, INK, FONT, FONT, LINE, MUTED)


def cluster(name, label, body, color="#CBD5E1", fill="#FFFFFF", style="rounded"):
    return ('  subgraph cluster_%s { label=<<FONT POINT-SIZE="12" COLOR="%s"><B>%s</B></FONT>>; labeljust=l; '
            'style="%s,filled"; color="%s"; fillcolor="%s"; penwidth=1.2; margin=14;\n%s  }\n'
            % (name, MUTED, esc(label), style, color, fill, body))


def fmt(n):
    return "{:,}".format(n)


# ---------------------------------------------------------------- 1. runtime
r = head("SATOM — runtime architecture",
         "Processes, queues and stores of one installation (HA pair). Source: deploy/*.service|path|timer, gunicorn.conf.py.",
         rankdir="LR")
r += cluster("clients", "Consumers", """
    browser [%s];
    apiclient [%s];
    clitool [%s];
""" % (box("Web console", ["browser · session + CSRF · RBAC"], "entry", 190),
       box("API v1 clients", ["/api/v1 · scoped tokens · OpenAPI"], "entry", 190),
       box("satom CLI", ["deploy/satom_cli · root via sudoers", "psql · systemctl · /healthz"], "cli", 190)),
    fill="#FAFBFD")
r += cluster("primary", "Primary node (read-write)", """
    nginx [%s];
    web [%s];
    sched [%s];
    recon [%s];
    timers [%s];
""" % (box("nginx", ["TLS 443 / 8443", "Host $http_host", "/healthz · /manual/"], "core", 150),
       box("satom.service — Flask app", ["gunicorn gthread 4 × 8", "127.0.0.1:8000", "views → services → clients"], "presentation", 210),
       box("satom-scheduler", ["own app instance", "scheduled actions · jobs · leases", "fires on the primary only"], "factory", 210),
       box("satom-reconciler", ["git-driven convergence (AUTO)", "staged self-update"], "factory", 210),
       box("Timers", ["responder 1 min — Sentinel apply/expire/verify", "alerts 15 min — cert · device · git · backup", "cert-renew daily 03:30"], "runner", 210))
    + cluster("st", "Stores", """
    pg [shape=cylinder, %s]; redis [shape=cylinder, %s]; vm [shape=cylinder, %s]; data [shape=cylinder, %s];
""" % (box("PostgreSQL 15", ["config · registry · jobs", "SoT index · read-write"], "store", 170),
       box("Redis", ["rate limits · cache", "loopback"], "store", 170),
       box("VictoriaMetrics", ["loopback only (no auth)", "per node · 396 days"], "store", 170),
       box("data/", ["sot/objects (content-addressed)", "reports · backups · queues"], "store", 170)), fill="#F7FCFB")
    + cluster("run", "Runners started by systemd .path (queue → oneshot)", """
    upd [%s]; scr [%s]; dia [%s]; integ [%s]; hg [%s];
""" % (box("updater", ["privileged · self-update steps"], "warn", 190),
       box("Script Library", ["unprivileged · no database"], "runner", 190),
       box("Diagram Studio recogniser", ["image/PDF → diagram · no DB"], "runner", 190),
       box("Integration hooks", ["unprivileged"], "runner", 190),
       box("hostguard", ["managed servers · desired.json"], "runner", 190)), fill="#FBFAFF"),
    color="#0A3F9F")
r += cluster("standby", "Standby node (read-only)", """
    pg2 [shape=cylinder, %s]; sync [%s]; recon2 [%s];
""" % (box("PostgreSQL replica", ["streaming · hot standby"], "store", 170),
       box("satom-ha-datasync", ["every 5 min · rsync pull of data/"], "runner", 190),
       box("satom-reconciler", ["fetches the primary's git"], "factory", 190)),
    color="#64748B", style="rounded,dashed")
r += cluster("ext", "Managed estate & integrations", """
    dev [%s]; hyp [%s]; idp [%s]; ext2 [%s]; llm [%s]; know [%s]; git [%s];
""" % (box("Fortinet appliances", ["FortiWeb · FortiGate · FortiADC", "FortiAnalyzer · FortiAuthenticator", "REST (httpx) + SSH (paramiko)"], "ext", 210),
       box("Hypervisors & servers", ["Proxmox targets · WSM hosts"], "ext", 210),
       box("Directory & MFA", ["LDAP · RADIUS · TOTP"], "ext", 210),
       box("DNS · IPAM · SMTP", ["DNS providers · NetBox · e-mail"], "ext", 210),
       box("LLM endpoint", ["Scout · Advisor"], "ext", 210),
       box("Knowledge & API packs", ["vendor API schemas · release notes"], "ext", 210),
       box("Git remote", ["code only · no device configs"], "ext", 210)), fill="#FFFCF7")
r += """
  browser -> nginx; apiclient -> nginx; clitool -> nginx [style=dashed, label="/healthz"];
  nginx -> web [penwidth=2.2, color="#0A3F9F"];
  web -> pg; web -> redis; web -> vm; web -> data;
  sched -> pg; sched -> vm [label="scrape 3 min"];
  data -> upd [label="queue", color="#7C3AED"]; data -> scr [color="#7C3AED"]; data -> dia [color="#7C3AED"];
  data -> integ [color="#7C3AED"]; data -> hg [color="#7C3AED"];
  web -> dev [label="read · gated write", color="#B45309", penwidth=1.8];
  sched -> dev [label="device_sync", color="#B45309"]; timers -> dev [color="#B45309", style=dashed];
  web -> hyp; web -> idp; web -> ext2; web -> llm; web -> know [style=dashed]; recon -> git [style=dashed];
  pg -> pg2 [label="WAL stream", color="#0F766E", penwidth=2.2];
  data -> sync [label="rsync (pulled)", color="#0F766E", style=dashed];
  recon -> recon2 [label="git fetch (pulled)", style=dashed];
  { rank=same; web; sched; recon; timers }
}
"""

# ---------------------------------------------------------------- 2. code layers
RANK = {"entry": 0, "cli": 0, "factory": 1, "presentation": 2, "auth": 2, "observability_lab": 2,
        "services": 3, "clients": 4, "registry": 4, "vendor": 4, "models": 5, "core": 6}
TITLES = {
    "entry": ("Entry points", ["wsgi.py → gunicorn", "scheduler_runtime · reconciler_runtime"]),
    "cli": ("satom CLI — deploy/satom_cli", ["no Python import of app/", "psql · systemctl · files · /healthz"]),
    "factory": ("App factory — app/__init__.py + app/factory/", ["create_app() · security headers · gates", "119 blueprints · seeds"]),
    "presentation": ("Presentation", ["views/ 125 · api_v1/ 14 · api/ 3", "templates 415 · JS 98 · CSS 18"]),
    "auth": ("auth/", ["login · MFA · LDAP · RADIUS", "session lock/epoch · decorators"]),
    "observability_lab": ("observability_lab/", ["lab dashboards"]),
    "services": ("services/ — business logic", ["flat modules + 5 sub-packages", "11 domains (next diagram)"]),
    "clients": ("clients/", ["BaseClient (httpx) + 1 per product", "client_for(appliance)"]),
    "registry": ("registry/", ["endpoint registry · loader · tree", "baselines: new firmware = data"]),
    "vendor": ("vendor/", ["satom_guikit"]),
    "models": ("models*.py", ["SQLAlchemy 2", "68 Alembic migrations"]),
    "core": ("core — app/*.py", ["extensions (db) · config · rbac", "permissions · migration_guard · runtime"]),
}
DRAW_DOWN, DRAW_UP = 5, 10
hidden = [(a, b, n) for (a, b), n in lay_edges.items()
          if n < (DRAW_UP if RANK[a] > RANK[b] else DRAW_DOWN)]
c = head("SATOM — code layers and how they are linked",
         "Measured (AST of app/ + deploy/satom_cli): %s modules · %s import links · %d%% of them inside functions. "
         "Grey = downward · red dashed = upward, against the layering. %d links under %d (down) / %d (up) not drawn: all are in the matrix and stats.json."
         % (fmt(len(nodes)), fmt(len(edges)), round(lazy_share * 100), len(hidden), DRAW_DOWN, DRAW_UP))
for k, (t, extra) in TITLES.items():
    n, ln = stats[k]
    c += '  %s [%s];\n' % (k, box(t, ["%s module%s · %s lines" % (fmt(n), "" if n == 1 else "s", fmt(ln))] + extra, k, width=240))
for rank in range(7):
    c += "  { rank=same; %s }\n" % "; ".join(k for k, v in RANK.items() if v == rank)
c += "  entry -> factory -> presentation -> services -> clients -> models -> core [style=invis, weight=20];\n"
for (a, b), n in sorted(lay_edges.items(), key=lambda x: -x[1]):
    up = RANK[a] > RANK[b]
    if n < (DRAW_UP if up else DRAW_DOWN):
        continue
    w = 0.8 + math.log10(n + 1) * 1.4
    if up:
        c += '  %s -> %s [xlabel="%d", color="#DC2626", fontcolor="#DC2626", style=dashed, penwidth=%.1f, constraint=false];\n' % (a, b, n, max(1.0, w * 0.7))
    else:
        c += '  %s -> %s [xlabel="%d", penwidth=%.1f];\n' % (a, b, n, w)
c += "}\n"

# ---------------------------------------------------------------- 3. services domain map (blocks, no edges)
own_fanin = collections.Counter()
for a, b, _ in edges:
    if b in D and D.get(a) != D[b]:
        own_fanin[b] += 1
top_mods = collections.defaultdict(list)
for m, n in own_fanin.most_common():
    if len(top_mods[D[m]]) < 4:
        top_mods[D[m]].append("%s (%d)" % (m.replace("app.services.", ""), n))
ROWS = [
    ("Orchestrate & observe", ["Orchestrator & Alerting", "Sentinel & AI (Scout, Advisor)", "Collector & Monitoring", "Source of Truth & history"]),
    ("Intent & change", ["Intent (templates, baselines, WAF)", "Executor (provisioning & changes)", "Diagrams & Architecture"]),
    ("Device integration", ["Device knowledge (API/GUI registry)", "Device access (read/write paths)"]),
    ("Extensibility & platform", ["Plugin Studio & Script Library", PLATFORM]),
]
m3 = head("SATOM — services/ domain map",
          "492 modules grouped by filename prefix into NAF-style domains (grouping is editorial; counts are measured). "
          "Under each domain: its most-used modules (imports from other domains).")
COLS, CW = 12, 82  # one HTML-table node on a 12-column grid: 4, 3 and 2 cells per band all fit exactly


def cell_html(title, lines, kind, span, height):
    stroke, fill = PAL[kind]
    rows = '<TR><TD ALIGN="LEFT"><FONT POINT-SIZE="13" COLOR="%s"><B>%s</B></FONT></TD></TR>' % (INK, esc(title))
    for ln in lines:
        rows += '<TR><TD ALIGN="LEFT"><FONT POINT-SIZE="10" COLOR="%s">%s</FONT></TD></TR>' % (MUTED, esc(ln))
    return ('<TD COLSPAN="%d" WIDTH="%d" HEIGHT="%d" FIXEDSIZE="TRUE" BGCOLOR="%s" COLOR="%s" STYLE="rounded" BORDER="1" '
            'CELLPADDING="8" ALIGN="LEFT" VALIGN="TOP"><TABLE BORDER="0" CELLPADDING="1" CELLSPACING="1">%s</TABLE></TD>'
            % (span, CW * span + 8 * (span - 1), height, fill, stroke, rows))


def band(label, items, kind="services"):
    span = COLS // len(items)
    height = 34 + 16 * max(len(ls) for _, ls in items)
    cells = "".join(cell_html(t, ls, k if isinstance(k, str) and k in PAL else kind, span, height) for t, ls, k in
                    [(t, ls, kind_of.get(t, kind)) for t, ls in items])
    return ('<TR><TD COLSPAN="%d" ALIGN="LEFT" CELLPADDING="2"><FONT POINT-SIZE="11" COLOR="%s"><B>%s</B></FONT></TD></TR><TR>%s</TR>'
            % (COLS, MUTED, esc(label.upper()), cells))


kind_of = {TITLES[k][0]: k for k in ("clients", "registry", "models", "core")}
kind_of["views/ · api_v1/ · api/ · auth/"] = "presentation"
pres_n = stats["presentation"][0] + stats["auth"][0]
pres_l = stats["presentation"][1] + stats["auth"][1]
rows_html = band("Presentation", [("views/ · api_v1/ · api/ · auth/",
                                   ["%s modules · %s lines · 119 blueprints" % (pres_n, fmt(pres_l))])])
for rl, doms in ROWS:
    rows_html += band(rl, [(dn, ["%d modules · %s lines" % (dstats[dn][0], fmt(dstats[dn][1]))] + top_mods[dn])
                           for dn in doms])
rows_html += band("Foundations", [(TITLES[k][0], ["%s modules · %s lines" % (fmt(stats[k][0]), fmt(stats[k][1])),
                                                  TITLES[k][1][0]]) for k in ("clients", "registry", "models", "core")])
m3 += '  grid [shape=plain, style="", label=<<TABLE BORDER="0" CELLSPACING="8" CELLPADDING="0">%s</TABLE>>];\n}\n' % rows_html

# ---------------------------------------------------------------- 3b. dependency structure matrix (hand-built SVG)
ORDER = ["factory", "presentation", "auth"] + [d for _, ds in ROWS for d in ds] + ["clients", "registry", "models", "core"]
LEVEL = {"factory": 0, "presentation": 1, "auth": 1, "clients": 3, "registry": 3, "models": 4, "core": 5}  # domains = 2
SHORT = {"presentation": "Presentation", "auth": "auth/", "clients": "clients/", "registry": "registry/",
         "models": "models", "core": "core", "factory": "app factory"}
for dn in DOMAINS:
    SHORT[dn] = dn.split(" (")[0]
SHORT[PLATFORM] = "Platform"


def key_of(m):
    return D.get(m) or (L[m] if L[m] in ORDER else None)


mat = collections.Counter()
for a, b, _ in edges:
    ka, kb = key_of(a), key_of(b)
    if ka and kb:
        mat[(ka, kb)] += 1
cell, left, top = 46, 250, 250
N = len(ORDER)
W, H = left + N * cell + 40, top + N * cell + 110
mx = max(v for (a, b), v in mat.items() if a != b)
pos = {k: i for i, k in enumerate(ORDER)}


def shade(v):
    t = math.log10(v + 1) / math.log10(mx + 1)
    lo, hi = (238, 240, 255), (49, 46, 129)
    return "rgb(%d,%d,%d)" % tuple(round(lo[i] + (hi[i] - lo[i]) * t) for i in range(3)), t


svg = ['<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" '
       'font-family="Inter, Helvetica, Arial, sans-serif">' % (W, H, W, H),
       '<rect width="100%" height="100%" fill="white"/>',
       '<text x="24" y="38" font-size="22" font-weight="700" fill="%s">SATOM — dependency structure matrix</text>' % INK,
       '<text x="24" y="62" font-size="12" fill="%s">Row imports column (number of import links, measured). '
       'Layers top to bottom: factory · presentation · 11 service domains (peers) · foundations. Red frame = a lower layer imports a higher one.</text>' % MUTED]
for k, i in pos.items():
    y = top + i * cell + cell / 2 + 4
    svg.append('<text x="%d" y="%.0f" font-size="12" text-anchor="end" fill="%s">%s</text>' % (left - 10, y, INK, esc(SHORT[k])))
    x = left + i * cell + cell / 2 + 4
    svg.append('<text transform="translate(%.0f,%d) rotate(-55)" font-size="12" fill="%s">%s</text>' % (x, top - 10, INK, esc(SHORT[k])))
for a in ORDER:
    for b in ORDER:
        x, y = left + pos[b] * cell, top + pos[a] * cell
        v = mat.get((a, b), 0)
        if a == b:
            svg.append('<rect x="%d" y="%d" width="%d" height="%d" fill="#E2E8F0" stroke="white"/>' % (x, y, cell, cell))
            if v:
                svg.append('<text x="%d" y="%d" font-size="10" text-anchor="middle" fill="%s">%d</text>' % (x + cell / 2, y + cell / 2 + 4, MUTED, v))
            continue
        fill, t = shade(v) if v else ("#FFFFFF", 0)
        up = LEVEL.get(a, 2) > LEVEL.get(b, 2)  # against the layering; domains are peers
        svg.append('<rect x="%d" y="%d" width="%d" height="%d" fill="%s" stroke="%s" stroke-width="%s"/>' % (
            x, y, cell, cell, fill, "#DC2626" if (up and v) else "#E2E8F0", "2" if (up and v) else "1"))
        if v:
            svg.append('<text x="%d" y="%d" font-size="11" text-anchor="middle" fill="%s">%d</text>' % (
                x + cell / 2, y + cell / 2 + 4, "white" if t > 0.55 else INK, v))
for i, (lab, span) in enumerate((("Presentation", 2), ("Domains (services/)", 11), ("Foundations", 5))):
    pass
for k in ("presentation", ORDER[3], "clients"):
    p = left + pos[k] * cell
    svg.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="2"/>' % (left, top + pos[k] * cell, left + N * cell, top + pos[k] * cell, INK))
    svg.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="2"/>' % (p, top, p, top + N * cell, INK))
ly = top + N * cell + 40
svg.append('<text x="%d" y="%d" font-size="11" fill="%s">Scale: </text>' % (left, ly, MUTED))
for i, v in enumerate((1, 10, 100, mx)):
    fill, _ = shade(v)
    svg.append('<rect x="%d" y="%d" width="28" height="16" fill="%s"/><text x="%d" y="%d" font-size="11" fill="%s">%d</text>' % (
        left + 50 + i * 80, ly - 12, fill, left + 84 + i * 80, ly, MUTED, v))
svg.append('<text x="%d" y="%d" font-size="11" fill="%s">Diagonal (grey) = links inside the same block. '
           'Domain grouping is editorial (filename prefix); every count is measured.</text>' % (left, ly + 28, MUTED))
svg.append("</svg>")
dsm_svg = "\n".join(svg)


os.makedirs(out, exist_ok=True)
for name, src in (("runtime", r), ("code-layers", c), ("code-domains", m3)):
    open(os.path.join(out, name + ".dot"), "w").write(src)

open(os.path.join(out, "code-dsm.svg"), "w").write(dsm_svg)
json.dump({
    "hidden_layer_edges": hidden,
    "matrix": [[a, b, v] for (a, b), v in mat.items()],
    "order": ORDER,
    "layers": {k: v for k, v in stats.items()},
    "layer_edges": [[a, b, n] for (a, b), n in lay_edges.most_common()],
    "domains": {k: v for k, v in dstats.items()},
    "domain_edges": [[a, b, n] for (a, b), n in dom_edges.most_common()],
    "fanin": fanin.most_common(15),
    "modules": len(nodes), "edges": len(edges), "lazy_share": lazy_share,
}, open(os.path.join(out, "stats.json"), "w"), indent=1)
print("ok", {k: v for k, v in sorted(dstats.items(), key=lambda x: -x[1][1])})
