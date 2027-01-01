"""Concept Map — the searchable "where is what" of this console.

SATOM has ~180 reachable GET endpoints across 79 blueprints. The sidebar shows
them grouped by ADOM (product), which answers *"what can I do here?"* but never
*"where does X live?"* — the question an operator actually asks. This module is
the answer: every navigable page, tagged with the CONCEPTS it serves, so a
free-text search ("certificate", "rollback", "who changed it") lands on the page
instead of on a manual.

Three rules hold this file honest, and each has a test in
``tests/test_concept_map.py``:

1. **The URL map is the authority on what exists.** Every parameterless GET
   endpoint is either in :data:`PAGES` or in :data:`EXCLUDED` with a reason.
   A page added without an entry FAILS the guard — it can never be silently
   missing from the map. The cost is one line per new endpoint; that is the
   price of the map never lying about coverage.
2. **Nothing here is a second source of truth for a URL or a permission.**
   Paths come from ``url_for``; the required permission is read off the view
   function (stamped by ``require_permission``), never re-declared here. A
   hand-copied permission column is how a map ends up advertising a page that
   403s.
3. **Identity keys are never translated.** ``concept`` keys and endpoint names
   are structural identity (same lesson as ``data-nav-group``, safeguards §68);
   only ``label``/``blurb`` are display text.

Concept keys are stable — they are the section anchors in URLs
(``/map/#cm-c-waf``), which anyone who bookmarks a cluster has saved.
"""
from __future__ import annotations

from flask import current_app, url_for


# --------------------------------------------------------------------------
# Concept clusters. `accent` is used ONLY as a decorative rule/dot on a white
# card — never as text colour and never as a fill behind text. This product is
# a light theme (safeguards §9m); a mid-tone hue as body text would be the
# grey-slab bug again.
# --------------------------------------------------------------------------
CONCEPTS: tuple[dict, ...] = (
    {
        "key": "fleet", "label": "Fleet & Discovery", "icon": "bi-globe2",
        "accent": "#0A3F9F",
        "blurb": "Which devices exist, how they are wired, and how to find an "
                 "object across all of them.",
    },
    {
        "key": "monitoring", "label": "Monitoring & Telemetry",
        "icon": "bi-activity", "accent": "#0A6978",
        "blurb": "Is it healthy right now, what did it look like an hour ago, "
                 "and who gets told when it is not.",
    },
    {
        "key": "waf", "label": "Web Application Firewall", "icon": "bi-shield-check",
        "accent": "#B03A12",
        "blurb": "FortiWeb protection: policies, signatures, exceptions and the "
                 "attacks they actually stopped.",
    },
    {
        "key": "adc", "label": "Application Delivery", "icon": "bi-diagram-3",
        "accent": "#15692A",
        "blurb": "FortiADC load balancing — virtual servers, pools and the ADC "
                 "signature sets.",
    },
    {
        "key": "config", "label": "Device Configuration", "icon": "bi-sliders",
        "accent": "#4C2A85",
        "blurb": "Reading and writing what is actually on a box, and the object "
                 "model behind it.",
    },
    {
        "key": "automation", "label": "Automation & Change", "icon": "bi-gear-wide-connected",
        "accent": "#7A4A00",
        "blurb": "Turning an intention into a reviewed, scheduled, audited "
                 "change on many devices at once.",
    },
    {
        "key": "resilience", "label": "Backup, Firmware & Recovery",
        "icon": "bi-box-seam", "accent": "#0A5F6C",
        "blurb": "The copies you fall back to, the versions you move between, "
                 "and the second node that takes over.",
    },
    {
        "key": "access", "label": "Identity & Access", "icon": "bi-person-badge",
        "accent": "#8B1C2A",
        "blurb": "Who may do what, proven by certificates and recorded in the "
                 "audit trail.",
    },
    {
        "key": "platform", "label": "Platform & Administration",
        "icon": "bi-hdd-stack", "accent": "#3D4550",
        "blurb": "SATOM itself: settings, its own database, its updates and its "
                 "reports.",
    },
    {
        "key": "dev", "label": "Developer & Extensibility", "icon": "bi-braces",
        "accent": "#5B4B00",
        "blurb": "Raw API access, tokens, scripting and custom views for people "
                 "extending the product.",
    },
)

CONCEPT_KEYS = tuple(c["key"] for c in CONCEPTS)


def _p(endpoint, label, concept, keywords, blurb):
    return {"endpoint": endpoint, "label": label, "concept": concept,
            "keywords": keywords, "blurb": blurb}


# --------------------------------------------------------------------------
# The map. `keywords` are the SEARCH surface — write the words an operator
# types under pressure ("cert expired", "rollback", "who changed"), not the
# words engineering uses in the module name.
# --------------------------------------------------------------------------
PAGES: tuple[dict, ...] = (
    # ---- Fleet & Discovery -------------------------------------------------
    _p("index", "Global Dashboard", "fleet",
       "home global overview fleet dashboard start landing all products",
       "Fleet-wide console spanning every ADOM."),
    _p("fortiweb_home", "FortiWeb Dashboard", "fleet",
       "fortiweb waf home dashboard adom",
       "The FortiWeb ADOM entry point."),
    _p("adc.index", "FortiADC Dashboard", "fleet",
       "fortiadc adc load balancer home dashboard adom",
       "The FortiADC ADOM entry point."),
    _p("faz.index", "FortiAnalyzer Dashboard", "fleet",
       "fortianalyzer faz logs analyzer dashboard adom",
       "FortiAnalyzer devices and their log intake."),
    _p("fac.index", "FortiAuthenticator Dashboard", "fleet",
       "fortiauthenticator fac identity radius dashboard adom",
       "FortiAuthenticator devices."),
    _p("fgt.index", "FortiGate Dashboard", "fleet",
       "fortigate fgt fortios firewall ngfw dashboard adom read-only",
       "The read-only FortiGate ADOM: device picker, unit status and its "
       "section pages."),
    _p("product.select", "ADOM Selector", "fleet",
       "adom product switch change context fortiweb fortiadc scope",
       "Choose which product scope this session works in."),
    _p("adom_assets.index", "Stored Assets", "fleet",
       "stored assets adom holds backups on the server config backup coverage "
       "days since last push never pushed serial number identity retired "
       "de-registered device history sot versions off-box firmware unclaimed "
       "orphan folder whose backup is this who owns this file",
       "Per ADOM: the config backups sitting on the backup server with a "
       "days-since-last-push grade, the configuration history split local vs "
       "off-box, firmware, and the identity — serial and every earlier name — "
       "of each device, including the ones that were de-registered."),
    _p("txn_trace.index", "Transaction Tracer", "monitoring",
       "trace request waf or app cookie set-cookie session har viewer "
       "open har file curl headers diff backend bypass vip timing tls "
       "reveal cookie value samesite httponly secure",
       "One request through the appliance and one straight to the backend, "
       "diffed — headers, cookies and a HAR you can read in the page."),
    _p("observatory.index", "HTTP Observatory", "monitoring",
       "observatory mozilla mdn security headers grade score a+ csp content "
       "security policy hsts strict transport security x-frame-options "
       "clickjacking referrer policy cookies secure httponly samesite sri "
       "subresource integrity cors corp coop coep nosniff redirect http to https "
       "header security fix published site revert undo report-only preload "
       "list export csv pdf report",
       "Grades every site an appliance publishes with the MDN HTTP Observatory "
       "tests, says whether FortiWeb, the application or the certificate "
       "caused each result, and applies the FortiWeb fix."),
    _p("manual.home", "Documentation Center", "platform",
       "documentation docs manual help guide how to user guide reference "
       "install installation api manual offline docs center handbook",
       "The product manual, served by this node: works without internet."),
    _p("wiki.index", "Wiki", "platform",
       "wiki knowledge base kb article articles how to howto runbook notes "
       "documentation write share team procedure topic tag search markdown "
       "restricted audience profile group adom global revision history "
       "comment comments reply follow subscribe subscription notification bell "
       "email export pdf zip confluence atlassian publish",
       "Articles the people who run the console write for each other, by "
       "topic and tags, published to Global or chosen ADOMs and optionally "
       "limited to profiles and groups; commented, followed, exported as "
       "Markdown or PDF and published to Confluence."),
    _p("diagram_studio.index", "Diagram Studio", "platform",
       "diagram diagrams drawing draw network diagram topology architecture flowchart "
       "visio vsdx drawio draw.io svg pdf image scan import recognise recognize ocr "
       "editor edit version history publish menu folder export",
       "Draw diagrams, import draw.io, Visio, SVG, PDF and pictures as editable "
       "diagrams, keep their versions and publish them into the Diagrams menu."),
    _p("diagram_studio.import_page", "Import diagrams", "platform",
       "import upload drawio draw.io visio vsdx vdx svg pdf png jpeg tiff scan picture "
       "photo whiteboard recognise recognize ocr convert diagram mermaid graphviz dot",
       "Upload drawings or pictures; they are recognised in a sandbox and reviewed "
       "before becoming editable diagrams."),
    _p("diagram_studio.libraries", "Symbol libraries", "platform",
       "symbol symbols icon icons stencil stencils library libraries shapes svg zip "
       "category categories network firewall server",
       "The built-in symbols and the icon libraries operators imported for Diagram Studio."),
    _p("scout.index", "Path Diagnostics", "monitoring",
       "formerly scout troubleshoot fault isolation which layer is broken localise "
       "diagnose service down slow backend firewall drop reset routing "
       "timeout ttfb connect tls handshake pool members vip virtual server "
       "server policy why is this broken where is the problem ladder",
       "Walks one published service down eleven rungs — appliance, object, name, "
       "front door, certificate, pool, route, backends, border path, decision, "
       "WAF — "
       "and stops at the first that fails, naming that layer with its "
       "evidence. Operator-started and object-given, which is what separates "
       "it from Sentinel."),
    _p("console.index", "Device Console", "config",
       "console cli ssh command line run command shell terminal type a command "
       "test password credential wrong login tac bundle support ticket fortinet "
       "case transcript reboot restore execute get show diagnose",
       "A CLI session to a registered appliance — the only place SSH writes in "
       "SATOM — plus a username/password test against any FortiOS device and a "
       "redacted transcript packaged for a Fortinet support ticket."),
    _p("sentinel.index", "Sentinel — Incidents", "monitoring",
       "sentinel incident attack detection anomaly correlation score band "
       "respond breach suspicious spike who attacked",
       "Correlated incidents across every signal Sentinel collects, scored and "
       "banded by how far it is allowed to act on its own."),
    _p("incidents.index", "Incidents", "monitoring",
       "incident ticket outage down unreachable runbook recovery vendor tac l3 "
       "case rma escalation history sat-inc",
       "Operational incidents (SAT-INC-) opened by runbooks or by hand, with "
       "their history and the vendor / L3 tickets that belong to them."),
    _p("what_changed.index", "What changed?", "monitoring",
       "what changed timeline last change undo revert cause outage shift on call "
       "history who changed monitor only blocks customer false positive",
       "Everything that changed or went wrong in the last hours on a service, "
       "a device or the fleet, with the likely causes, Undo, and the services "
       "that only log attacks for a while."),
    _p("prevention.expiries", "Expiring soon", "monitoring",
       "expiry expires renewal licence license contract support certificate token "
       "firmware end of support eos eol days left",
       "Everything that runs out soon: licences, support contracts, certificates, "
       "SATOM's own tokens, firmware support and exceptions to review."),
    _p("prevention.backup_safety", "Usable backups and restore drill", "monitoring",
       "backup missing old restorable drill try out proven restore disaster recovery "
       "device backup password default on",
       "Which devices have a copy they could be restored from, which do not and "
       "why, and when each copy was last tried out."),
    _p("prevention.freeze", "Days without changes", "monitoring",
       "freeze change freeze blackout holiday no changes stop writes maintenance "
       "emergency override calendar",
       "Periods in which SATOM writes nothing to devices, who set them, and the "
       "emergency permission."),
    _p("prevention.watch", "Clock and logs", "monitoring",
       "clock time ntp drift offset silent logs stopped syslog attack log missing",
       "Devices whose clock is wrong and devices that stopped sending logs."),
    _p("prevention.checks", "Checks before and after a change", "monitoring",
       "before after change check worse backends down http code certificate sessions",
       "What each change did to the services: backends, answer, time, certificate "
       "and sessions, just before it and just after it."),
    _p("prevention.exceptions", "Exceptions to review", "monitoring",
       "waf exception review date end still needed false positive carve-out old",
       "WAF exceptions with an end date: keep them with a reason, change them or "
       "remove them."),
    _p("what_changed.monitor_only", "Monitor only", "monitoring",
       "monitor mode only log alert stop blocking false positive blocked good "
       "customer emergency minutes end now extend",
       "The services that only log attacks for a while, with the time left, "
       "and the form to start one."),
    _p("service_requests.index", "Requests from owners", "monitoring",
       "request exception false positive approve reject new service certificate renewal owner "
       "server maintenance backend out",
       "What application owners ask the WAF team for, and the servers they took "
       "out of service for a while."),
    _p("device_retire.index", "Retired devices", "fleet",
       "retire decommission remove delete device appliance end of life replace "
       "last backup licence report leave satom",
       "Devices on their way out of SATOM with what is still to do, and the "
       "reports of those that left."),
    _p("shift_handover.index", "Shift handover", "monitoring",
       "shift handover hand over next person on call summary notes confirm open "
       "failed due this week e-mail night",
       "What the next person must know, written by SATOM: what is open, changed, "
       "failed and due, with notes, and who confirmed having read it."),
    _p("sentinel.ml", "Sentinel Machine Learning", "monitoring",
       "machine learning ml anomaly detection fortiweb hmm svm threat model "
       "parameter learning running discarded false positive exception verdict",
       "What each FortiWeb machine learning model knows, what it detected, and "
       "the attack / false positive decision on each detection."),
    _p("sentinel.overview", "Sentinel Overview", "monitoring",
       "sentinel overview health pipeline how it works demo scenario "
       "simulation weights score bands cve mirror kev sync decisions refused "
       "proposals log",
       "Operations › Sentinel: health, the pipeline and the score explained, "
       "ten scenarios against the live engine, the local CVE mirror and the "
       "log of every decision, refused ones included."),
    _p("sentinel.context", "Sentinel Context", "monitoring",
       "sentinel context trusted source maintenance window topology false "
       "positive scanner whitelist suppress",
       "What Sentinel must NOT call an attack: trusted sources, maintenance "
       "windows and the topology it scores against."),
    _p("sentinel.docs", "Sentinel Architecture", "monitoring",
       "sentinel architecture how it works weights scoring bands action "
       "catalog reference explain",
       "How Sentinel decides — rendered from the live weights and action "
       "catalog, not from a transcription."),
    _p("sentinel.policies", "Sentinel Response Policies", "automation",
       "sentinel policy response action arm automatic block gate approval "
       "semi-auto band",
       "Which responses Sentinel may take by itself, which need a human, and "
       "the gates in front of the ones that can block traffic."),
    _p("sentinel.blocklist", "IP blocking", "automation",
       "security ip blocking block source address vip cloudflare fortigate "
       "quarantine sentinel blocklist border feed threat external connector "
       "release unblock false positive ttl expiry publish mirror",
       "Block a source address in front of a VIP, at the FortiGates, at "
       "Cloudflare or both, see where each block is enforced, and release it. "
       "Also the feed a border firewall can read."),
    _p("device_accounts.index", "Device accounts", "access",
       "security device accounts administrator login password rotation "
       "emergency break glass temporary user leaver satom-svc trusted host "
       "second factor unknown administrator sealed copy",
       "The logins SATOM keeps on the devices, the emergency password, users "
       "for a few hours, and every administrator a device has."),
    _p("settings.sentinel_section", "Sentinel Settings", "monitoring",
       "sentinel settings configure knobs kill switch arm response tune "
       "thresholds enable sweep ingest window baseline outbound sync",
       "Every value Sentinel is configured by. Health, the pipeline, the score "
       "and the demo lab are on the overview (Operations › Sentinel)."),
    _p("appliances.index", "Appliances", "fleet",
       "devices inventory appliance host add register credentials ip serial model",
       "The device inventory — every managed box and how SATOM reaches it."),
    _p("architecture.index", "Service Diagram", "fleet",
       "topology map diagram network wiring vip service graph live diagrams "
       "copy to diagram studio",
       "Whole-fleet service topology drawn from the device cache (Diagrams › "
       "Service Diagram, live)."),
    _p("netarch.index", "Architecture", "fleet",
       "architecture drawing design network segments vlan firewall policy "
       "flow hits traffic from where to where backend probe fortigate "
       "interfaces scout sentinel live diagrams copy to diagram studio",
       "Operator-drawn network diagrams: FortiGate interfaces and policies "
       "with hit counters, drawn segment to segment, plus back-end probes "
       "(Diagrams › Architecture, live)."),
    _p("fleet_objects.index", "Fleet Objects", "fleet",
       "objects across devices compare duplicate inventory pools servers",
       "One object type across every device at once."),
    _p("waf.index", "WAF Overview", "fleet",
       "waf fleet overview posture blocking monitor mode detection unprotected "
       "coverage charts statistics protections weak tls stale snapshot",
       "Fleet-wide FortiWeb posture: what blocks, what only watches, what is "
       "protected by nothing."),
    _p("waf.inventory", "WAF Inventory", "fleet",
       "every server policy fleet wide list filter csv export virtual server "
       "pool profile certificate tls plain http disabled",
       "Every server policy on every visible FortiWeb, filterable and "
       "exportable."),
    _p("waf.profiles", "WAF Profiles", "fleet",
       "web protection profile inline offline predefined custom unused orphan "
       "signature policy slots filled usage",
       "Every web protection profile, how many policies use it, and how much "
       "of it is filled in."),
    _p("waf.coverage", "WAF Coverage", "fleet",
       "protection matrix per device adom heatmap gaps signatures bot "
       "mitigation geo block json xml openapi validation csrf cookie",
       "Protection-by-scope matrix: which WAF features each device's policies "
       "actually switch on."),
    _p("waf.artifacts", "WAF Artifacts", "fleet",
       "artifacts fleet wide file backed objects xml schema xsd dtd wsdl "
       "openapi grpc json schema lua scripting held missing blocked at risk "
       "borrowed orphan empty library store migration blockers sweep",
       "FLEET-WIDE: every file-backed WAF object the estate needs, whether "
       "SATOM holds it, and which policies cannot be migrated without it."),
    _p("waf.forge_signatures", "FORGE Signatures", "fleet",
       "forge signature custom waf implement deploy fortiweb package verdict",
       "Every signature FORGE sent, its verdict on each FortiWeb and where it runs."),
    _p("waf.exceptions", "WAF Exceptions", "fleet",
       "exception carve out waiver false positive signature disable custom "
       "signature inventory who has it fleet wide library version rollback "
       "restore stale orphan bot geo syntax cookie url encryption file",
       "Every authored WAF/signature carve-out across the estate, which scopes "
       "hold each one, and whether it can be rolled back."),
    _p("search.index", "Search", "fleet",
       "find search free text lookup where is object policy pool certificate "
       "adom search radius client address user ip host",
       "Free-text search over the synced configuration of the active ADOM's "
       "appliances."),
    _p("dns_tool.index", "DNS Lookup", "fleet",
       "dns resolve record a cname lookup nslookup dig zone spo regex policy name fqdn",
       "Resolve names and inspect DNS records from the console."),
    _p("dns_tool.resolvers", "DNS Resolvers", "fleet",
       "dns resolver server nameserver lookup columns query which dns",
       "The DNS servers the DNS Lookup queries, shared by every ADOM."),
    _p("device_provision.index", "Device Provisioning", "fleet",
       "onboard new device bootstrap enroll zero touch provision",
       "Bring a new appliance under management."),
    _p("analysis.index", "Fleet Analysis", "fleet",
       "analysis orphans freshness cardinality subelements wpp matrix report",
       "Cross-device analytics: orphans, staleness, cardinality."),
    _p("packet_capture.index", "Packet Capture", "monitoring",
       "packet capture sniffer pcap wireshark tshark tls decrypt ssl keylog "
       "private key follow stream display filter tcpdump trace traffic",
       "Run the FortiWeb sniffer and read the capture in SATOM, TLS decrypted."),
    _p("response_times.index", "Response Times", "monitoring",
       "latency response time percentile p50 p90 p95 p99 slow traffic analysis "
       "backend wait user device leg traffic log error rate 4xx 5xx",
       "How long real requests take, and whether the time goes to the server, the device or the user."),

    # ---- Monitoring & Telemetry -------------------------------------------
    _p("monitoring.index", "Device Health", "monitoring",
       "health cpu memory disk sessions alerts capacity guardrail device up down",
       "Appliance cards, capacity guardrails and health alerts."),
    _p("monitoring.satom", "SATOM Health", "monitoring",
       "self health this installation nodes units redundancy crypto healthz",
       "The health of this installation, not of the devices."),
    _p("service_monitor.index", "Service Monitor", "monitoring",
       "service probe http tcp reachability uptime latency synthetic check",
       "Synthetic probes against the services the devices publish."),
    _p("deep_monitor.index", "Deep Monitors", "monitoring",
       "deep monitor probe custom threshold cadence detailed",
       "Per-object deep probes with their own cadence."),
    _p("monitor_analytics.index", "Dashboards", "monitoring",
       "boards panels charts trends analytics dashboard metricsql history",
       "Dashboards over the metric store, panel by panel."),
    _p("service_checks.index", "Service Checks", "monitoring",
       "service check synthetic website screenshot certificate expiry ssl tls https http "
       "vpn ssl-vpn sslvpn openvpn ipsec ike wireguard dns ssh smtp port uptime",
       "Prove a service answers at its own protocol level: web pages with a screenshot "
       "and certificate, SSL VPN, OpenVPN, IPsec, WireGuard, DNS, SSH, SMTP, TLS, TCP."),
    _p("monitor_reports.index", "Monitoring Reports", "monitoring",
       "report daily weekly period summary export scheduled pdf",
       "Periodic reports built from monitoring data."),
    _p("metrics.index", "Metrics", "monitoring",
       "metrics graphs timeseries chart range traffic throughput",
       "Time-series charts over the collected metrics."),
    _p("metrics_admin.index", "Metric Collection", "monitoring",
       "collector scrape interval top-n target victoriametrics store tuning",
       "Which collectors run, how often, and how the store is doing."),
    _p("capacity.index", "Capacity", "monitoring",
       "capacity limits headroom licence policies count sizing",
       "How close each device is to its structural limits."),
    _p("notifications.index", "Notifications", "monitoring",
       "alerts bell notification inbox unread warning message",
       "The alert inbox for this user."),

    # ---- Web Application Firewall -----------------------------------------
    _p("web_protection.index", "Web Protection", "waf",
       "waf profile inline protection signature policy protect ruleset",
       "FortiWeb protection profiles and what they enforce."),
    _p("attack_search.index", "Attack Search", "waf",
       "attack log incident blocked event forensics threat hunting evidence",
       "Search the attack log across the FortiWeb fleet."),
    _p("signatures.index", "Signatures", "waf",
       "signature ips update sync base device attack definitions",
       "Signature sets and their sync state per device."),
    _p("fgt.ips_overview", "IDS / IPS", "waf",
       "ips ids fortigate cve blocked detected coverage signature protection",
       "Which attacks each FortiGate blocks or only detects, and one CVE in all of them."),
    _p("fgt.ips_signatures", "IPS Signatures", "waf",
       "ips fortigate signature catalogue cve severity action",
       "Every IPS signature of a FortiGate."),
    _p("fgt.ips_policies", "IPS Sensors and Policies", "waf",
       "ips sensor fortigate policy sniffer inspection",
       "Which FortiGate policies use IPS, and the sensors behind them."),
    _p("exceptions.index", "Exceptions", "waf",
       "exception carve-out false positive allow bypass url exclusion",
       "The carve-outs that stop a legitimate request being blocked."),
    _p("server_objects.index", "Server Objects", "waf",
       "server policy virtual server pool real server backend vip",
       "Server policies, virtual servers and pools on one device."),
    _p("appids.index", "Application IDs", "waf",
       "application id appid catalogue naming ownership app registry",
       "The application catalogue policies are attributed to."),
    _p("service_owners.index", "Service owners", "waf",
       "owner contact responsible application owner who owns a policy virtual server assign "
       "csv import self service my services external user",
       "Who runs the application behind each service, and the services nobody owns."),
    _p("classification.index", "Classification", "waf",
       "classification tier criticality label taxonomy risk grading",
       "How applications are graded and labelled."),
    _p("line_profiles.index", "Line Profiles", "waf",
       "line profile segment network certificate class wpp template declaration",
       "What each classification line receives: segments, certificate class "
       "and the Web Protection Profile a new policy starts from."),
    _p("workspace.index", "Workspace", "waf",
       "workspace scratch working set staging draft",
       "The per-user working set of objects."),

    # ---- Application Delivery ---------------------------------------------
    _p("adc.signatures", "ADC Signatures", "adc",
       "fortiadc signature web attack ips cve catalogue policy set waf adc",
       "The web attack and IPS signatures of a FortiADC, and its signature policies."),
    _p("adc.wizard_virtual_server", "ADC Virtual Server Wizard", "adc",
       "wizard virtual server create vip load balance new adc guided",
       "Guided creation of an ADC virtual server."),
    _p("adc.clone", "ADC Clone / Migrate", "adc",
       "clone migrate copy move virtual server adc dependencies compare",
       "Copy virtual servers to this or another FortiADC with everything they use."),
    _p("adc_api.structure_tree", "ADC Structure", "adc",
       "structure dependency tree virtual server objects references adc",
       "Every object a FortiADC virtual server can use, and what names it."),

    # ---- Device Configuration ---------------------------------------------
    _p("section_config.index", "Configuration", "config",
       "configuration live device section browse edit settings on box",
       "Browse and edit what is actually on the selected device."),
    _p("registry.index", "Endpoint Registry", "config",
       "registry endpoint api urn coverage schema object model",
       "Every device endpoint SATOM knows how to talk to."),
    _p("registry.search", "Registry Search", "config",
       "registry search endpoint find urn api path",
       "Find an endpoint in the registry by name or path."),
    _p("registry.reconcile", "Registry Reconcile (FortiWeb)", "config",
       "reconcile registry drift sweep dead endpoint retire confirm apply "
       "fortiweb missing stale",
       "Compare the registry against what the sweep actually reached, and "
       "retire the endpoints no appliance answers."),
    _p("registry.api_versions", "API Versions (FortiWeb)", "config",
       "api version firmware line matrix preflight field divergence 7.6 8.0 "
       "fortiweb unmeasured",
       "Which fields each firmware line really carries — the same API "
       "version is not the same set of fields."),
    _p("apilib_fieldmap.index", "API Field Renames", "config",
       "api field rename renamed map mapping firmware upgrade clone lost "
       "added library version compat",
       "Tell the API library that a field was renamed between two builds, "
       "so a rename is not reported as a field lost plus one added."),
    _p("build_compat.index", "Build Compatibility", "config",
       "build compatibility firmware build field matrix exists missing cli only "
       "channel compare builds skipped field api library",
       "Which fields each firmware build serves, by REST and by CLI, and what "
       "a write would skip on each target build."),
    _p("schema_builds.index", "Schema Builds", "config",
       "schema builds new build harvest cli tree schema not harvested adapter "
       "api library firmware",
       "Builds the fleet runs whose schema nobody harvested yet, with a "
       "Harvest button, and the per-product schema adapters."),
    _p("adc_api.reconcile", "Registry Reconcile (FortiADC)", "adc",
       "reconcile registry drift sweep dead endpoint retire confirm apply "
       "fortiadc missing stale",
       "The FortiADC registry against what the sweep reached."),
    _p("adc_api.api_versions", "API Versions (FortiADC)", "adc",
       "api version firmware line matrix preflight field divergence fortiadc "
       "unmeasured",
       "Which fields each FortiADC firmware line really carries."),
    _p("structure.index", "Object Structure", "config",
       "structure tree dependency hierarchy object relationships coverage",
       "The dependency tree of FortiWeb objects and its registry coverage."),
    _p("section_catalog.index", "Section Catalog", "config",
       "catalog approved template section desired state library",
       "Approved templates grouped by the section they configure."),
    _p("logs.index", "Device Logs", "config",
       "log device traffic event syslog history tail",
       "Logs pulled from the device itself."),

    # ---- Automation & Change ----------------------------------------------
    _p("templates.matrix", "Template compatibility matrix", "automation",
       "template matrix compatibility firmware build fits adapt unmeasured blocked version",
       "Every template of the ADOM against every firmware build it knows."),
    _p("provisioning.compare", "Compare templates", "automation",
       "compare template newer version diff field valid build device variables adapt",
       "A template against a newer version, field by field, valid or not on a build."),
    _p("templates.index", "Templates", "automation",
       "template desired state reusable config snippet draft approve",
       "Reusable configuration fragments, drafted and approved."),
    _p("mass_deploy.index", "Mass Deploy", "automation",
       "mass bulk deploy push template many devices fleet rollout smtp mail "
       "ntp dns wpp web protection profile canary secret",
       "Approved templates pushed to one or many devices in one job."),
    _p("factory_catalog.index", "Factory Catalog", "automation",
       "factory predefined default wpp web protection profile vendor catalog "
       "firmware build api version template deep rediscovery",
       "The vendor's predefined Web Protection Profiles, stored once per "
       "firmware build and API version, compared across builds and saved as "
       "templates."),
    _p("provisioning.index", "Provisioning", "automation",
       "provision system profile rollout apply many devices baseline",
       "System profiles that push a baseline onto devices."),
    _p("provisioning.baselines", "Baselines", "automation",
       "baseline zone line department combination matrix standard",
       "The zone x line x department grid of expected configuration."),
    _p("change_requests.index", "Change Requests", "automation",
       "change request approval workflow cr ticket review sign off document",
       "The review-and-approve workflow before a change lands."),
    _p("cr_types.index", "Change Management Types", "automation",
       "change management type change mgt types change type category cr taxonomy "
       "workflow definition objects",
       "The kinds of change request the workflow accepts."),
    _p("scheduled_actions.index", "System Automations", "automation",
       "schedule cron timer recurring job automation periodic task system "
       "maintenance housekeeping backup sync sweep",
       "SATOM's own housekeeping, on a schedule."),
    _p("automations.index", "Scheduler", "automation",
       "scheduler automations schedule automation cutover planned change policy backend "
       "certificate swap maintenance window operator reboot upgrade "
       "firmware ha failover certificate renewal lifecycle custom rest",
       "Fleet work you schedule for a chosen time."),
    _p("triggers.index", "Triggers", "automation",
       "trigger event condition alert fired when an alert orchestrator "
       "orchestration event driven rule if this then that cooldown filter "
       "api event change approved window opening automation finished chain",
       "What starts an automation: an event narrowed to the occurrences that matter."),
    _p("event_automations.index", "Automations on a trigger", "automation",
       "automation on a trigger react to an alert run a process on an event "
       "call an api when run a script studio app hook notify playbook "
       "orchestrator chain rehearsal armed",
       "What happens when a trigger matches: a process, an app, a script, an API call."),
    _p("calendar_plan.index", "Change Calendar", "automation",
       "calendar change window schedule day grid planned upcoming "
       "maintenance when timeline",
       "Every scheduled change on one grid, by day."),
    _p("reach_batch.index", "Backend Reachability", "automation",
       "reachability backend pool member reachable down batch list "
       "source destination policy probe ping before clone",
       "Check a list of services' backends on both boxes, without "
       "opening a workspace."),
    _p("config_compare.index", "Config Compare", "automation",
       "compare difference drift source destination policy pool "
       "certificate content routing web protection profile package",
       "Everything behind a service on both boxes, subtracted."),
    _p("wsm.index", "Web Server Manager", "automation",
       "linux web server ssh vhost nginx apache files certificates packages services cron "
       "sudo credentials hosting cpanel health memory disk cpu load processes failed "
       "service monitoring agent",
       "Linux web servers over SSH with your own account (Linux ADOM)."),
    _p("wsm.audit", "Web Server Manager operations log", "automation",
       "web server manager audit operations ssh user sudo linux log csv",
       "Every operation the Web Server Manager ran, with the three identities."),
    _p("jobs.manager", "Job Manager", "automation",
       "job queue running task progress history background worker",
       "Everything SATOM is doing or has done, with its result."),
    _p("naming.index", "Naming Rules", "automation",
       "naming convention rule pattern standard object name validate",
       "The naming conventions objects are held to."),
    _p("naming.discovery", "Naming Discovery", "automation",
       "naming discovery convention adopt adapt scheme pattern consensus existing object names",
       "The naming conventions your devices already follow, ready to adopt into the scheme."),
    _p("segments.index", "Segments", "automation",
       "segment grouping zone scope selection cohort",
       "Groupings used to target automation at a subset of the fleet."),
    _p("upgrade_flow.index", "Upgrade Flow", "automation",
       "upgrade flow staged rollout firmware plan sequence maintenance",
       "The staged plan for moving a fleet between versions."),
    _p("migration_report.index", "Migration Report", "resilience",
       "migration report upgrade target build will configuration survive "
       "firmware block translate warn verdict",
       "One appliance's configuration against a target build: what blocks, "
       "what is translated, what to check."),

    # ---- Backup, Firmware & Recovery --------------------------------------
    _p("backups.index", "Device Backups", "resilience",
       "backup device config save restore snapshot copy download",
       "Configuration backups taken from the appliances."),
    _p("system_backup.index", "System Backup & Restore", "resilience",
       "system backup restore bundle source of truth sot rollback recovery disaster",
       "SATOM's own backups, the source-of-truth store and how to recover."),
    _p("system_backup.compare", "Backup Compare", "resilience",
       "compare diff version drift changed config before after",
       "Structural diff between two recorded versions of a device."),
    _p("import_backup.index", "Import Backup", "resilience",
       "import upload backup file snapshot restore external ingest",
       "Bring an externally-taken backup into SATOM."),
    _p("firmware.index", "Firmware", "resilience",
       "firmware version upgrade downgrade image flash release build",
       "Firmware images and what is running where."),
    _p("appliances.flash_reports", "Flash Reports", "resilience",
       "flash report before after upgrade downgrade evidence firmware history",
       "Before/after evidence for every firmware flash."),
    _p("ha.index", "High Availability", "resilience",
       "ha failover standby replica peer node cluster redundancy",
       "The primary/standby pair and its replication state."),
    _p("ha.drill", "Failover drill", "resilience",
       "failover drill test standby take over proof last proven check monthly",
       "Tests whether the standby could take over right now, without switching anything."),
    _p("ha.switch", "Guide for a real switch", "resilience",
       "failover switch promote way back old primary commands checklist result",
       "The steps and commands to make the standby the primary node, and the way back."),
    _p("self_update.index", "Software Update & HA", "resilience",
       "update satom version upgrade self reconciler deploy release install",
       "Updating SATOM itself, on both nodes."),
    _p("container_ops.index", "Container operations", "resilience",
       "docker container compose agent restart update image release certificate proxy health stack",
       "A Docker node's services, release and proxy certificate, through the operations agent."),

    # ---- Identity & Access -------------------------------------------------
    _p("users.index", "Users", "access",
       "user account login create disable password person operator",
       "Console accounts."),
    _p("profiles.index", "Permission Profiles", "access",
       "profile permission role rbac grant access rights authorisation "
       "adom confine restrict scope per adom tenant global",
       "What each role is allowed to do."),
    _p("auth.profile", "My Profile", "access",
       "my profile password language 2fa preferences me account settings",
       "Your own account: password, language, two-factor."),
    _p("directory_connections.index", "Directory Connections", "access",
       "directory connections ldap active directory fortiauthenticator fac radius "
       "app sign in login source bind dn groups",
       "The LDAP and FortiAuthenticator directories a Plugin Studio app sign-in "
       "checks people against."),
    _p("directory_connections.signin_index", "App Sign-in", "access",
       "app sign in sign-in apps only portal two factor 2fa grants who may sign in "
       "plugin studio app login",
       "Which Plugin Studio apps carry their own sign-in, their rules and grants."),
    _p("audit.index", "Audit Log", "access",
       "audit trail who did what when history change accountability forensics",
       "Every action SATOM took, by whom, from where."),
    _p("cert_manager.index", "Certificate Manager", "access",
       "certificate tls ssl expiry renew acme chain ca pki",
       "Certificates on the devices and on SATOM itself."),
    _p("cert_manager.renewals", "Certificate Renewals", "access",
       "renewal journal acme expiry automatic certificate history",
       "The renewal journal for both nodes."),
    _p("cert_manager.providers", "Certificate Providers", "access",
       "certificate provider ca class e class c internal external issuer",
       "The certificate providers a new certificate is issued with."),

    # ---- Platform & Administration ----------------------------------------
    _p("settings.index", "Settings", "platform",
       "settings configuration preferences admin console alerts smtp language adom",
       "The admin console — every SATOM-level setting."),
    _p("integrations.index", "Integrations", "platform",
       "integration external system connect webhook api third party cloudflare",
       "External systems SATOM talks to."),
    _p("diag_battery.index", "Diagnostic Battery", "platform",
       "diagnose battery commands discovery log collection troubleshooting cli help tree",
       "Which diagnose commands Log Collection runs, per ADOM."),
    _p("database.index", "Database", "platform",
       "database table sql postgres rows schema query browse",
       "SATOM's own database, browsable."),
    _p("reports.inbox", "Report Inbox", "platform",
       "report inbox generated document output delivered archive",
       "Generated reports waiting to be read."),
    _p("scout.reports", "Path Diagnostics Reports", "monitoring",
       "path diagnostics reports saved walks history ladder report verdict metrics",
       "Every Path Diagnostics walk, saved with the metrics around it."),
    _p("advisor.index", "Scout", "platform",
       "scout advisor ai advisor ai assistant llm suggestion analysis chat help",
       "Scout, the AI assistant over your own fleet data."),
    _p("advisor.agent_conversations", "Agent conversations", "platform",
       "scout agents ask agent consultation transcript other agent specialist peer",
       "Every consultation Scout held with another agent, with its transcript."),
    _p("settings.diagnostics", "Diagnostics", "platform",
       "node diagnostics self check install check support bundle health check",
       "Run the node's self-checks and download a support bundle."),
    _p("settings.errors", "Errors", "platform",
       "error reference error id traceback exception 500 something went wrong report bug browser script error",
       "Look up the reference a user saw on an error page and download its report."),
    _p("settings.api_gateway", "API Gateway", "platform",
       "api gateway publish rest api fortiweb proxy openapi swagger client ranges external access",
       "Publish SATOM's REST API through a FortiWeb: proxies, client ranges, CLI and OpenAPI."),
    _p("settings.session_analysis", "Session analysis", "platform",
       "session analysis recording record user activity replay screen timeline troubleshoot reproduce problem",
       "Record what one user does, for a limited time, to see how a problem happens."),
    _p("monitoring.infra", "Infrastructure Health", "platform",
       "infrastructure gitea peer off-box external dependency health",
       "Cross-node and off-box dependencies."),
    _p("monitoring.encryption", "Encryption Posture", "platform",
       "encryption tls posture channel replication cipher in transit",
       "Which channels are encrypted, and how."),

    # ---- Developer & Extensibility ----------------------------------------
    _p("api_explorer.index", "API Explorer", "dev",
       "api explorer rest call endpoint try request response swagger",
       "Call device and SATOM APIs interactively."),
    _p("api_tokens.index", "API Tokens", "dev",
       "token api key bearer credential integration machine access",
       "Tokens for programmatic access to SATOM."),
    _p("adc_api.index", "FortiADC API", "dev",
       "adc api console rest fortiadc raw call",
       "Raw API console scoped to FortiADC."),
    _p("faz_api.index", "FortiAnalyzer API", "dev",
       "faz api console rest fortianalyzer raw call jsonrpc",
       "Raw API console scoped to FortiAnalyzer."),
    _p("fac_api.index", "FortiAuthenticator API", "dev",
       "fac api console rest fortiauthenticator raw call",
       "Raw API console scoped to FortiAuthenticator."),
    _p("fgt_api.index", "FortiGate API", "dev",
       "fgt api console rest fortigate fortios cmdb raw call",
       "Raw API console scoped to FortiGate."),
    # Label is the page's OWN <title>, not a name invented here: it already
    # carries the half that separates it from fleet-wide "WAF Artifacts"
    # (waf.artifacts). The two differ by SCOPE, so both blurbs say their scope
    # out loud — a search for "artifacts" used to return two identical names.
    _p("artifacts.index", "WAF Artifacts — statistics", "waf",
       "artifact xml schema xsd dtd wsdl openapi grpc idl json lua script file "
       "upload capture push clone migrate content -7694 statistics numbers "
       "counts object types per device adom scope this device",
       "The artifact numbers for the ONE (device, ADOM) this session stands "
       "on, with the reference explaining why a configuration-only clone "
       "creates these objects EMPTY."),
    _p("artifacts.inventory", "Artifact inventory", "waf",
       "artifact inventory statistics filter orphan used by policy spo "
       "coverage migration missing stale where held "
       "upload edit author version file manage delete capture "
       "schema xsd wsdl openapi grpc idl json lua editor online view "
       "fetch from application url download soap ?wsdl import include",
       "What SATOM holds, where each copy lives, which server policies need "
       "it, and which policies are blocked on content nobody has."),
    _p("artifacts.audit", "Artifact device audit", "waf",
       "artifact audit device appliance per device evidence export csv json "
       "blocked at risk borrowed orphan divergence profile wpp web protection "
       "profile policy walk failed stale migration readiness inventory all",
       "Everything SATOM knows about file-backed WAF objects, grouped by "
       "device and exportable: which policies were walked, which walks failed, "
       "which artifacts are blocked, and where two boxes hold different "
       "content under one name."),
    _p("lua_studio.index", "Lua Studio", "dev",
       "lua script studio code automation custom logic editor",
       "Author and run Lua automation scripts."),
    _p("plugins.index", "Report Studio", "dev",
       "report studio plugin custom view extension add-on module install",
       "Custom views built on top of SATOM."),
    _p("plugins.gallery", "Plugin Gallery", "dev",
       "gallery published plugin browse custom view share",
       "Published custom views, for everyone."),
    _p("plugins.publishers", "Trusted publishers", "dev",
       "trusted publisher ed25519 key signature builder signed plugin package",
       "Publisher keys whose signed views and widgets SATOM accepts into testing."),
    _p("scripts.index", "Plugins", "automation",
       "plugins scripts run operator form schedule cron saved run python",
       "Run the plugins (scripts) your administrators published, now or on a schedule."),
    _p("user_groups.index", "Groups", "access",
       "group groups team users members share app access people",
       "Named sets of users; Plugin Studio apps are shared with groups or people."),
    _p("studio.index", "Plugin Studio", "dev",
       "plugin studio python studio console repl sandbox dataset script library form operator "
       "run publish version ide edit compare diff versions database lookup "
       "query builder dropdown table join field data store connection api "
       "postgres app plugin diagram process flow output action",
       "Python scripts (Python code only) with a form, a sandboxed console, data stores, "
       "connections to external APIs and databases, and apps (form + diagram + "
       "output) published into Operations > Plugins."),
)


# --------------------------------------------------------------------------
# Every remaining parameterless GET endpoint, with WHY it is not on the map.
# One line per endpoint is the price of the guard; the guard is what makes the
# map's coverage claim true instead of aspirational.
# --------------------------------------------------------------------------
EXCLUDED: dict[str, str] = {
    "device_retire.begin": "sub-view of appliances.detail (Retire this device)",
    "device_retire.detail": "sub-view of device_retire.index (one device)",
    "device_retire.report_pdf": "pdf download of device_retire.detail",
    "device_retire.download_backup": "file download of device_retire.detail",
    "database.py_console_page": "old URL; redirects to studio.index (Console)",
    "database.legacy_scripts": "old /database/scripts URLs; redirect to /studio/scripts",
    "script_library.index": "redirects to studio.index (the Scripts pane)",
    "notifications.export_csv": "csv download of notifications.index",
    "notifications.guide_page": "help page of notifications.index",
    "observability_lab.proxy": "proxy for the lab's embedded tools",
    # 2026-11-17: Monitoring moved under /observability/monitoring/; these
    # answer 308 from the old paths (views/monitoring_legacy.py).
    **{"monitoring_legacy.old_%s%s" % (n, rest): "old Monitoring URL; 308 to /observability/monitoring/"
       for n in ("monitoring", "monitoring_analytics", "metrics", "analysis")
       for rest in ("", "_rest")},
    "script_library.kit": "zip download (developer kit)",
    "settings.update_sources_state": "json feed",
    "settings.outbound_proxy_state": "json feed",
    "factory_catalog.compare": "detail page of factory_catalog.index",
    # JSON feeds consumed by a page's own JS.
    "advisor.attachable": "json feed",
    "advisor.tools": "json feed", "advisor.usage": "json feed",
    "advisor.agent_registry": "json feed",
    "advisor.knowledge": "json feed",
    "advisor.knowledge_export": "zip download of Settings > AI > Skills & knowledge",
    # Fetched by the Software Update page's own JS after it renders.
    "self_update.package_feed": "json feed",
    # The Apps-only portal: the console is not there to map it into.
    "apps_portal.home": "apps portal", "apps_portal.account": "apps portal",
    "apps_portal.logout": "logout",
    "apps_portal.service_report_pdf": "pdf download of the app Service report",
    "studio.icons": "json feed",
    "self_update.apipack_inspect": "json feed",
    "self_update.ha_link_check": "json feed — the HA card's Re-check button",
    # Fetched by the Deploy Clone pane (Settings) when it opens and while a
    # job runs; the pane itself is settings.index.
    "settings.deploy_clone_state": "json feed",
    "analysis.data": "json feed", "analysis.inventory": "json feed",
    "analysis.deep_objects": "json feed", "analysis.faz_ops": "json feed",
    "analysis.freshness": "json feed", "analysis.orphans": "json feed",
    "analysis.subelements": "json feed", "analysis.wpp_matrix": "json feed",
    "architecture.topology_data": "json feed", "architecture.map_data": "json feed",
    "architecture.picker": "html fragment",
    "bookmarks.panel": "html fragment", "bookmarks.devices": "json feed",
    "adom_assets.files": "json feed",
    # The three helper tools are API-only blueprints; their UI is rendered by
    # a page that is already on the map, so these two are feeds, not pages.
    "cert_inspect.targets": "json feed", "txn_trace.context": "json feed",
    "observatory.api_targets": "json feed", "observatory.api_history": "json feed",
    "observatory.api_fixes": "json feed", "observatory.api_preload_status": "json feed",
    "observatory.api_export_csv": "file download", "cert_manager.renewals_durability": "json feed",
    # Operations -> Wiki: the editor and the two moderator pages are doors
    # on wiki.index (its header links them); the tag list is its JS feed.
    "wiki.new": "form", "wiki.topics": "sub-view of wiki.index",
    "wiki.groups": "redirect to user_groups.index", "wiki.api_tags": "json feed",
    "wiki.subscriptions": "sub-view of wiki.index",
    "wiki.confluence_targets": "redirect to integrations.index", "wiki.export_zip": "download",
    "database.report_column_values": "json feed", "database.table": "sub-view of database.index",
    "device_provision.data": "json feed", "dns_tool.records_list": "json feed",
    "dns_tool.records_schema": "json feed", "jobs.index": "json feed",
    "dns_tool.spo_regex_get": "json feed",
    "jobs.all_jobs": "json feed", "metrics.api_data": "json feed",
    "monitor_analytics.cadence": "json feed", "monitor_analytics.catalog": "json feed",
    "monitor_analytics.data": "json feed", "metrics_admin.data": "json feed",
    "waf.api_summary": "json feed",
    "waf.api_artifacts": "json feed",
    "waf.api_exceptions": "json feed",
    "waf.export": "file download — the panel that drives it is on all five /waf pages",
    "metrics_admin.peer_store": "json feed", "metrics_admin.snapshots": "json feed",
    "metrics_admin.stores": "json feed", "monitoring.data": "json feed",
    "deep_monitor.data": "json feed", "monitor_reports.data": "json feed",
    "monitor_reports.preview": "json feed", "monitoring.satom_data": "json feed",
    "monitoring.satom_history": "json feed",
    "service_monitor.data": "json feed", "notifications.unread": "json feed",
    "service_checks.data": "json feed", "service_checks.history": "json feed",
    "service_checks.screenshot": "image of a check", "service_checks.look": "image of a check",
    "sentinel.data": "json feed", "appids.comment_bindings": "json feed",
    "sentinel.blocklist_feed":
        "machine endpoint — the blocklist feed as plain text, fetched by a "
        "FortiGate threat-feed connector with a token in the path. It answers "
        "without a session on purpose (a firewall cannot log in), so it is not "
        "a page a person navigates to and must not be offered as one: the URL "
        "is a credential. Sentinel.blocklist is the page that shows it.",
    "device_accounts.opener": "script download of device_accounts.index",
    "device_accounts.emergency_take": "GET redirects to device_accounts.index",
    "device_accounts.temporary_show": "GET redirects to device_accounts.index",
    "device_accounts.review_csv": "csv download of device_accounts.index",
    "search.results": "sub-view of search.index",
    "build_compat.diff": "sub-view of build_compat.index",
    "build_compat.history": "sub-view of build_compat.index",
    # The picker feed behind the Scout name field: the same two adapters rung 1
    # reads, scoped by visible_appliances, so the picker can never offer a name
    # the ladder would then fail to look for. Its page is scout.index.
    "scout.objects": "json feed",
    "settings.ai_state": "json feed", "settings.preview_alerts": "json feed",
    "settings.git_info": "json feed", "settings.hypervisor_state": "json feed",
    "settings.dns_backends_state": "json feed",
    "settings.library_pip_drift": "json feed", "settings.library_pip_state": "json feed",
    "settings.library_updates": "json feed", "settings.node_cert_state": "json feed",
    "settings.peer_libraries": "json feed",
    "settings.peer_system_packages": "json feed", "scripts.cron_preview": "json feed", "script_library.lookup_catalog": "json feed", "script_library.lookup_related": "json feed", "settings.system_packages_state": "json feed", "settings.peer_services": "json feed",
    "settings.services_state": "json feed", "settings.services_peers": "json feed",
    "settings.software_inventory": "json feed", "settings.peer_software_inventory": "json feed",
    "container_ops.state": "json feed", "container_ops.status": "json feed",
    "settings.thresholds_state": "json feed", "settings.trust_store_state": "json feed",
    "settings.load_state": "json feed",
    "system_backup.external_content": "json feed", "system_backup.external_diff": "json feed",
    "system_backup.external_download": "file download",
    "audit.export_csv": "file download — the Export CSV button on audit.index",
    "naming.discovery_csv": "file download — the CSV export on naming.discovery",
    "registry.api_versions_export": "file download",
    "registry.api_versions_export_pdf": "file download",
    "adc_api.api_versions_export": "file download",
    "adc_api.api_versions_export_pdf": "file download",
    "api_explorer.cli_coverage_block": "json feed",
    "api_explorer.build_info": "json feed",
    "api_explorer.endpoint_fields": "json feed",
    "adc_api.cli_coverage_block": "json feed",
    "firmware.parse_name": "json feed",
    "system_backup.external_files": "json feed", "system_backup.external_outline": "json feed",
    "system_backup.external_search": "json feed",
    "system_backup.git_bundle_external_download": "file download",
    "system_backup.git_bundle_external_list": "json feed",
    "exceptions.type_fields": "json feed", "firmware.manifest": "json feed",
    "exceptions.signature_lookup": "json feed",
    "logs.history": "json feed",
    "diag_battery.discover_status": "json feed",
    "logs.status": "json feed", "regex_lab.examples": "json feed",
    "release_notes.advise": "json feed", "release_notes.data": "json feed",
    "release_notes.issues": "json feed", "release_notes.notes": "json feed",
    "release_notes.advisory":
        "json feed — the Upgrade Advisory's verdicts for ONE move, fetched by the Advisor tab "
        "of the release-notes modal (behind #rnAdvShow). It is meaningless "
        "without ?current= and ?target=: opened bare it answers 400, so it is "
        "not a destination a person navigates to. release_notes.index is the "
        "page that drives it.",
    "cert_manager.settings": "moved into settings.index",
    # Sub-pages reached FROM a mapped page — listing them doubles the map's
    # size and halves its signal.
    "cert_manager.device_cert": "detail view of cert_manager.index",
    "cert_manager.new": "create form of cert_manager.index",
    "change_requests.new": "create form of change_requests.index",
    "database.report_new": "create form of database.index",
    "database.plugin_dataset_new": "create form of database.index (Plugin datasets)",
    "lua_studio.new": "create form of lua_studio.index",
    # Verbs of artifacts.inventory. They were reachable from artifacts.index
    # and from artifacts.manage before; index is reference-only and manage was
    # a second copy of the inventory, so pointing these reasons at either would
    # describe a form that no longer exists.
    "artifacts.upload": "form action of artifacts.inventory",
    "artifacts.capture": "form action of artifacts.inventory",
    "artifacts.blob": "file download from artifacts.inventory",
    "artifacts.api_list": "JSON feed of artifacts.inventory",
    "artifacts.object_page": "detail view of artifacts.inventory",
    "artifacts.save": "form action of artifacts.inventory",
    "artifacts.delete": "form action of artifacts.object_page",
    "artifacts.raw": "inline view from artifacts.object_page",
    "artifacts.refresh_refs": "form action of artifacts.inventory",
    "artifacts.api_refs": "JSON feed of artifacts.inventory",
    "artifacts.api_coverage": "JSON feed of artifacts.inventory",
    "artifacts.api_fetch_hints": "JSON feed of artifacts.inventory",
    "plugins.new": "create form of plugins.index",
    "provisioning.new": "create form of provisioning.index",
    "provisioning.baseline_new": "create form of provisioning.baselines",
    "scheduled_actions.new": "create form of scheduled_actions.index",
    "automations.new": "create form of automations.index",
    "triggers.new": "create form of triggers.index",
    "event_automations.new": "create form of event_automations.index",
    # Auth flow — reachable without a session, never a destination.
    "auth.login": "auth flow", "auth.logout": "auth flow",
    "auth.two_factor": "auth flow", "auth.forgot_password": "auth flow",
    # Machinery: health probes, service worker, selftest, legacy redirects.
    "healthz": "health probe", "healthz_backups": "health probe",
    "healthz_cert_renewals": "health probe", "healthz_primary": "health probe",
    "healthz_reconciler": "health probe",
    "updiag": "health probe", "favicon_ico": "asset",
    "service_worker": "asset", "upload_worker": "asset",
    "_selftest_403": "selftest", "_selftest_404": "selftest",
    "_selftest_error": "selftest",
    "product.switch": "action, not a page",
    "product.fortiadc_home": "legacy redirect to adc.index",
    "product.placeholder_home": "scaffold for placeholder ADOMs",
    "diagram_studio.api_diagrams": "json feed of diagram_studio.index",
    "diagram_studio.api_folders": "json feed of diagram_studio.index",
    "diagram_studio.api_libraries": "json feed of diagram_studio.libraries",
    "diagram_studio.api_categories": "json feed of diagram_studio.libraries",
    "concept_map.index": "this page",
    "concept_map.data": "json feed",
    "settings.api_gateway_cli": "text download of settings.api_gateway",
    "settings.api_gateway_openapi": "json download of settings.api_gateway",
    "settings.status_page_script": "script download of settings.api_gateway",
    "appliances.inspector_bulk": "Policy Inspector of the rows ticked on appliances.index",
    "studio.doc_new": "form of studio.index (Docs)",
    "users.wizard_data": "json feed",
    "users.external_data": "json feed",
}


# --------------------------------------------------------------------------
# Introspection over the live URL map — the authority, not this file.
# --------------------------------------------------------------------------
def page_endpoints(app=None) -> set[str]:
    """Every parameterless GET endpoint a browser can land on.

    Deliberately NOT ``render_template``-based: several real pages render
    through helpers, so that heuristic reports them as feeds. The shape of the
    URL is the honest signal; classification is then explicit, above.
    """
    app = app or current_app
    out: set[str] = set()
    for rule in app.url_map.iter_rules():
        if "GET" not in rule.methods or rule.arguments:
            continue
        if rule.rule.startswith("/static") or rule.rule.startswith("/api/"):
            continue
        if rule.endpoint.startswith("static"):
            continue
        out.add(rule.endpoint)
    return out


def required_permission(endpoint: str, app=None):
    """The permission the view itself declares, or ``None``.

    Read off the stamp ``require_permission`` leaves on the wrapper. Never
    re-declared in :data:`PAGES` — a hand-copied permission column drifts, and
    a map that drifts advertises pages that 403.
    """
    app = app or current_app
    fn = app.view_functions.get(endpoint)
    return getattr(fn, "__required_permission__", None) if fn else None


def global_only(endpoint: str, app=None) -> bool:
    """True when the view only answers in the Global ADOM.

    Read off the ``__global_only__`` stamp the view carries (same rule as the
    permission: the view states it, this file never re-declares it). Such a
    page enforces the ADOM in its body, so a plain link opened from a product
    ADOM would bounce; :func:`build` pins its link to the Global ADOM instead.
    """
    app = app or current_app
    fn = app.view_functions.get(endpoint)
    return bool(getattr(fn, "__global_only__", False)) if fn else False


def user_passes(user, perm) -> bool:
    """Whether *user* passes a stamp: one key, or a tuple of keys any of
    which opens the page (``require_any_permission``). ``None`` passes."""
    if perm is None:
        return True
    try:
        if not (user is not None and user.is_authenticated):
            return False
        if isinstance(perm, (tuple, list, frozenset, set)):
            return any(user.can(p) for p in perm)
        return bool(user.can(perm))
    except Exception:  # noqa: BLE001 — an odd user object hides the row, never 500s
        return False


def _perm_label(perm):
    """The stamp as the map prints it: ``a or b`` for an any-of stamp."""
    if perm is None or isinstance(perm, str):
        return perm
    return " or ".join(perm)


#: URL prefix of the Observability area and the key that opens it (operator
#: request 2026-11-17). The gate is enforced once, by path, in
#: ``views.observability_lab`` — every page under the prefix, SATOM's
#: Monitoring views and the proxied app alike. Links ask :func:`area_gate`
#: so no menu entry or map row offers a page the gate then answers 403 to.
AREA_PREFIX = "/observability"
AREA_PERMISSION = "observability.access"


def area_gate(endpoint: str, app=None):
    """The area key *endpoint* sits behind (``observability.access`` for a
    route under ``/observability``), or ``None``."""
    app = app or current_app
    try:
        rules = app.url_map._rules_by_endpoint.get(endpoint) or ()
    except Exception:  # noqa: BLE001
        return None
    for rule in rules:
        r = rule.rule
        if r == AREA_PREFIX or r.startswith(AREA_PREFIX + "/"):
            return AREA_PERMISSION
    return None


def may_open(user, endpoint: str, app=None) -> bool:
    """The route stamp AND the area gate: what a link must ask."""
    gate = area_gate(endpoint, app)
    if gate and not user_passes(user, gate):
        return False
    return user_passes(user, required_permission(endpoint, app))


def _visible(page, user, app) -> bool:
    return may_open(user, page["endpoint"], app)


def build(user=None, app=None) -> list[dict]:
    """The clusters, resolved to real URLs and filtered to what *user* may open.

    A cluster with no visible page is dropped entirely — an empty heading is a
    promise the console does not keep.
    """
    app = app or current_app._get_current_object()
    by_concept: dict[str, list[dict]] = {}
    for page in PAGES:
        if not _visible(page, user, app):
            continue
        # NOT wrapped: a registered endpoint whose URL cannot be built is a
        # bug, and swallowing it would make the page VANISH from the map —
        # indistinguishable from "this page does not exist", which is the one
        # thing the map must never say wrongly. :func: reports
        # dangling entries; this raises on anything it could not have caught.
        if global_only(page["endpoint"], app):
            href = url_for(page["endpoint"], _adom="global")
        else:
            href = url_for(page["endpoint"])
        by_concept.setdefault(page["concept"], []).append({
            "endpoint": page["endpoint"], "label": page["label"],
            "blurb": page["blurb"], "keywords": page["keywords"],
            "href": href, "permission": " + ".join(
                p for p in (area_gate(page["endpoint"], app),
                            _perm_label(required_permission(page["endpoint"], app))) if p) or None,
        })
    clusters = []
    for concept in CONCEPTS:
        pages = by_concept.get(concept["key"], [])
        if not pages:
            continue
        clusters.append({**concept, "pages": sorted(pages, key=lambda p: p["label"])})
    return clusters


def coverage(app=None) -> dict:
    """What the map claims vs what the URL map holds.

    Surfaced on the page itself. A map that quietly omits pages reads exactly
    like a complete one — so it says the number out loud.
    """
    app = app or current_app._get_current_object()
    live = page_endpoints(app)
    mapped = {p["endpoint"] for p in PAGES}
    return {
        "live": len(live),
        "mapped": len(mapped & live),
        "excluded": len(set(EXCLUDED) & live),
        "unmapped": sorted(live - mapped - set(EXCLUDED)),
        "dangling": sorted(mapped - live),
    }
