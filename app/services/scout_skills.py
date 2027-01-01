"""Scout skills -- one written procedure per kind of question.

A skill is NOT another agent. Same model, same loop, same tool gate. For one
kind of question it changes only what Scout is TOLD: a short procedure
(``guide``) appended to the system prompt, and the tools that procedure needs
(``tools``) instead of the whole catalog -- a local model choosing among 8
tools picks better and reads a shorter prompt than one choosing among 25.

* A caller that knows the task names the skill (False-Positive Triage sends
  ``waf-triage``). Free chat text is matched against each skill's
  ``triggers``; when no skill matches, or more than one does, Scout runs
  exactly as before (every tool, no guide) -- a wrong procedure is worse than
  none.
* Narrowing what is ADVERTISED never narrows what is callable:
  ``advisor.call_tool`` still runs any read-only tool the model names, so a
  misrouted question loses guidance, never capability.
* No skill writes. A change is still a ``satom-proposal`` the operator
  approves (docs/product-rules.md).

Adding one: an entry in :data:`SKILLS` whose tools all exist in
``advisor.TOOLS`` (tests/test_scout_skills.py holds that), a section in
docs/user-guide.md (Scout > Skills) and in the Docs Center. The specialists
that share these skills are in :mod:`scout_team`.
"""
from __future__ import annotations

import re

# --------------------------------------------------------------------------- #
#  waf-triage: the text False-Positive Triage sends with each request.          #
#  Moved here from app/views/attack_search.py (2026-12-05) WORD FOR WORD: the   #
#  view parses ``VERDICT:`` / ``RISK:`` out of the reply, so this contract is   #
#  the skill's output format and must not drift from that parser.               #
# --------------------------------------------------------------------------- #
def waf_judge_brief(proposal_fence: str) -> list[str]:
    """Opening of the "judge this block" request, up to the ranked types."""
    return [
        'A WAF block is under investigation. Judge it.',
        '',
        'Answer in EXACTLY this shape:',
        'Line 1 — `VERDICT: false-positive` or `VERDICT: true-attack` or '
        '`VERDICT: uncertain`',
        'Line 2 — `RISK: low` / `medium` / `high` / `unacceptable` — the risk of '
        'ADDING an exception for this, not the risk of the request.',
        'Then at most 8 lines of plain reasoning, naming the fields that decide it.',
        '',
        'ONLY IF the verdict is false-positive AND the risk is low or medium, add '
        'the carve-out as a `' + proposal_fence + '` block, scoped as '
        'narrowly as the evidence allows (a specific URL/parameter/signature, '
        'never a blanket disable). If the verdict is true-attack or the risk is '
        'high or unacceptable, emit NO proposal block and say plainly that the '
        'block should stand.',
        '',
        # The module that produced the block decides where the exception goes,
        # and the entry does not say so in those words. Handing the ranking over
        # stops the model reaching for a signature exception to fix a protocol
        # -constraint block -- a carve-out that validates, applies, and does not
        # unblock anything.
        'The block was produced by a specific FortiWeb module, so the carve-out '
        'belongs to THAT module. Ranked for this entry, best first:',
    ]


def waf_field_brief(proposal_fence: str) -> list[str]:
    """How a question about ONE attack-log field is to be answered. The view
    inserts the field name between the first line and this block."""
    return [
        'Answer in at most 8 short lines of plain language, for someone who '
        'operates the WAF but may not know FortiWeb internals. Say what the '
        'field means, what THIS value implies for this particular block, and '
        'what to look at next. If the entry does not carry enough to answer, '
        'say which field or which page would.',
        '',
        # The authoring path is a separate, audited endpoint with a scope gate,
        # a justification box and a two-step device write. A carve-out drafted
        # here would arrive with none of that, so this path is told plainly not
        # to produce one -- and attack_search._quarantine_stray_proposals
        # disposes of any it produces anyway. Telling it is not trusting it.
        'Do NOT draft, propose or emit an exception, carve-out or `'
        + proposal_fence + '` block here. This is an explanation, not '
        'an authoring step. The operator has a separate button for that and it '
        'is the one that records an approval.',
    ]


# --------------------------------------------------------------------------- #
#  The registry                                                                 #
# --------------------------------------------------------------------------- #
#: The how-to procedure. Also the general part of Scout's prompt
#: (``advisor.KNOWLEDGE_PROMPT``).
HOWTO_GUIDE = (
    "When the operator asks HOW to do something, WHERE a setting or page is, "
    "or what an object, field or endpoint is, look it up before you answer; do "
    "not answer from memory. find_in_satom gives the SATOM page; "
    "where_in_fortinet the menu path in that appliance's own Fortinet GUI; "
    "object_schema the object's fields (label, type, choices, range, whether "
    "the GUI shows it, REST or CLI); api_lookup the REST endpoint; docs_search "
    "the SATOM manual. Call tools with English words (translate the question "
    "if needed) and try other words once if a search finds nothing. The device "
    "tools answer for the appliance's EXACT build: never offer a field, choice, "
    "menu or endpoint the result does not list, and never fill a gap with what "
    "another firmware or your own training knows -- say it was not measured on "
    "this build. When the layout is not from the same build, say so. "
    "docs_search results are documentation, not device evidence. Then give the "
    "steps, link the SATOM page (its url) where the operator does it, and "
    "mention when a field is outside the GUI (SATOM writes it in the page's "
    "'Not in GUI, but in CLI' section). You never make the change yourself."
    "\n\nFor Fortinet firmware release notes -- known or resolved bugs, what a "
    "build fixes, an upgrade from one build to another -- call release_notes "
    "and answer only from its result, citing bug ids and versions. If a build "
    "is missing from the corpus, say so; never fill it from your training."
)

#: "How do I see the failed jobs?" asks for a page, not for the jobs: it keeps
#: the full catalog, whose general part answers how-to questions.
_HOWTO = (r"\bhow (do|can|to|should|would)\b|\bwhere (is|are|do|can)\b"
          r"|\bc[oó]mo (se|puedo|hago|configur\w*|creo|agreg\w*|actualiz\w*|veo)\b"
          r"|\bd[oó]nde (est[aá]n?|se|puedo|configur\w*|encuentro|veo)\b")

SKILLS: dict[str, dict] = {
    "ip-blocking": {
        "title": "Block or release a source address",
        "when": "Chat questions about blocking or releasing a source address, at a "
                "FortiGate or at Cloudflare.",
        "tools": ["list_appliances", "ip_blocking", "list_incidents", "incident",
                  "search_logs", "audit_events", "docs_search"],
        "guide": (
            "1. ip_blocking first: is the engine armed, which VIPs exist, which "
            "places can enforce for the attacked one, is the address already "
            "blocked.\n"
            "2. Two addresses are involved and must not be mixed up: the SOURCE "
            "to block and the VIP under attack. With no VIP there is no block.\n"
            "3. Judge the source before recommending a block: list_incidents, "
            "incident and search_logs for that address. A CDN, proxy or company "
            "egress is shared by many clients; blocking it drops all of them.\n"
            "4. Recommend the place from the facts: Cloudflare sees only proxied "
            "names; a FortiGate sees the real client only when no proxy is in "
            "front of it.\n"
            "5. 'Why is X blocked' or 'X cannot get in': the block's reason, who "
            "made it, its expiry and what each place read back.\n"
            "6. You cannot block or release. Give the source, the VIP, the place "
            "and the hours, and send the operator to Administrator > Security > "
            "IP blocking."),
        # Named exactly, because "block" alone belongs to waf-triage; pick()
        # gives this one precedence.
        "triggers": [r"\bblock(ed|s|ing)?\b.{0,40}(\bips?\b|\baddress(es)?\b|\bsource\b|\bcloudflare\b|\bfortigate\b|\d+\.\d+\.\d+\.\d+)",
                     r"(\bips?\b|\baddress\b|\d+\.\d+\.\d+\.\d+).{0,40}\bblock(ed|ing)?\b",
                     r"\bbloque\w*\b.{0,40}(\bips?\b|\bdirecci[oó]n|\bcloudflare\b|\bfortigate\b|\d+\.\d+\.\d+\.\d+)",
                     r"(\bips?\b|\d+\.\d+\.\d+\.\d+).{0,40}\bbloque\w*", r"\bunblock\b",
                     r"\bdesbloque\w*", r"\bquarantine", r"\bcuarentena\b", r"\bblocklist\b"],
        "wins_over": ["waf-triage", "incident-review"],
        # A question about a WAF verdict that happens to quote an address.
        "unless": r"fals[eo]|\bwaf\b|\bexcep[tc]|carve-?out|attack[- ]log",
    },
    "waf-triage": {
        "title": "WAF block / false-positive triage",
        "when": "Every False-Positive Triage request, and chat questions about a WAF "
                "block, a false positive or an exception.",
        "tools": ["list_appliances", "list_server_policies", "list_exceptions",
                  "search_logs", "object_schema", "where_in_fortinet",
                  "recent_config_changes", "docs_search"],
        "guide": (
            "1. Name the FortiWeb module that blocked it (main_type / sub_type): "
            "the exception belongs to THAT module, never to a blanket disable.\n"
            "2. Decide from the fields that carry the attack (URL, parameter, "
            "signature id, matched pattern), not from the source address alone.\n"
            "3. Before drafting anything, list_exceptions for the appliance: an "
            "existing exception that already covers it means the block has "
            "another cause.\n"
            "4. search_logs for the same source or URL in the window: one block "
            "is a sample, a pattern is evidence.\n"
            "5. A field you need to explain or fill: object_schema for this "
            "build, never your training.\n"
            "6. Say plainly when the block should stand."),
        "triggers": [r"false[- ]?positive", r"falso[s]? positivo", r"\bwaf\b",
                     r"\bblock(ed|s|ing)?\b", r"\bbloque(o|a|ado|ada|an)\b",
                     r"\bexception\b", r"\bexcepci[oó]n", r"carve-?out",
                     r"attack[- ]log"],
        "wins_over": ["incident-review"],
    },
    "service-down": {
        "title": "Service down / unreachable / wrong route",
        "when": "Chat questions about a service that is down or unreachable, a timeout "
                "or 502/503/504, or where traffic is routed.",
        "tools": ["list_appliances", "list_server_policies", "list_path_reports",
                  "path_report", "route_lookup", "device_health",
                  "metrics_context", "search_logs", "list_incidents",
                  "recent_jobs", "recent_config_changes", "audit_events"],
        "guide": (
            "1. list_path_reports for the object; if one is recent, path_report "
            "and EXPLAIN its verdict (it is a measurement, do not contradict "
            "it). If none is recent, propose a path_walk.\n"
            "2. Routing: route_lookup on the appliance for each backend "
            "address, and on any FortiGate in between for the same address. "
            "A private backend that only the default route catches is the "
            "classic wrong-door fault. A route table says where traffic WOULD "
            "leave; the walk's Path rung (FortiAnalyzer) says where it DID -- "
            "when they disagree, a policy route or SD-WAN rule is deciding.\n"
            "3. Correlate the same window: search_logs (with the report_id), "
            "list_incidents, recent_jobs, recent_config_changes, audit_events "
            "(who changed what, when).\n"
            "4. Answer: the failing layer, the evidence, what could NOT be "
            "looked at, and the one next check."),
        "triggers": [r"\bdown\b", r"\bunreachable\b", r"can'?t reach",
                     r"cannot reach", r"not reachable", r"no responde",
                     r"\bca[ií]d[oa]\b", r"no (carga|abre|llega)", r"\btime[d ]?out\b",
                     r"\b50[234]\b", r"\brout(e|es|ing)\b", r"\bruta[s]?\b",
                     r"\benrutamiento\b", r"sale por"],
    },
    "incident-review": {
        "title": "Security incident review",
        "when": "Chat questions about a Sentinel incident (INC-…) or an attack: what "
                "happened and what got through.",
        "tools": ["list_appliances", "list_incidents", "incident", "search_logs",
                  "list_server_policies", "ip_blocking", "recent_config_changes",
                  "docs_search"],
        "guide": (
            "1. A reference (INC-...) goes to incident. Without one, "
            "list_incidents and take the highest score first.\n"
            "2. Separate blocked from passed. Blocked is an attempt; what passed "
            "is what a person must look at.\n"
            "3. The score and its factors are measured: explain them, never "
            "recompute them. model_opinion is an opinion; say so if you use it.\n"
            "4. search_logs for the same source and window: other policies, other "
            "devices, other kinds of attack.\n"
            "5. ip_blocking: is the source already blocked, and until when.\n"
            "6. Answer: what was tried, what got through, what nobody could see "
            "(a layer marked unknown is not healthy) and one next step. Blocking "
            "and closing are done by the operator in Sentinel."),
        "triggers": [r"\binc-\d", r"\bincident(e?s)?\b", r"\bincidente\b", r"\bsentinel\b",
                     r"\battack(s|ed|ers?|ing)?\b", r"\bataques?\b", r"\batac(ad[oa]s?|an(te|do)?|aron)\b"],
        "unless": _HOWTO,
    },
    "ml-review": {
        "title": "FortiWeb machine learning review",
        "when": "Chat questions about FortiWeb machine learning: whether a model "
                "protects, what it detected, or whether a detection is a false positive.",
        "tools": ["list_appliances", "machine_learning", "list_incidents", "incident",
                  "search_logs", "list_exceptions", "recent_config_changes",
                  "docs_search"],
        "guide": (
            "Answer only what was asked, in at most 15 lines, no table over 6 rows.\n"
            "1. machine_learning first, with the appliance_id when one is named. It is "
            "the LAST READING: give its age (models_read_minutes_ago). Over an hour, ask "
            "the operator to press Read models now in Sentinel > Machine learning.\n"
            "2. protects_now decides. A Running parameter with protects_now = no is "
            "NOT still learning: the FortiWeb is building its model again and judges "
            "nothing meanwhile. If it lasts over an hour, the fix is Rebuild Parameter, "
            "in the FortiWeb's own GUI: it learns from zero and loses its exceptions. "
            "Only Collecting, Building and Testing wait for more traffic. unknown means "
            "nobody could check.\n"
            "3. The FortiWeb detects, a person decides: operator_verdict is what the "
            "operator said, never the machine's label. If you disagree with it, say so "
            "and why.\n"
            "4. Judge the value, not the score: attack syntax in a field that does not "
            "need it is an attack, also when only machine learning saw it. An ordinary "
            "value in a new format is a false positive. search_logs for the same "
            "source: a source that tries other attacks settles it.\n"
            "5. If ordinary values started to be reported at one moment, "
            "recent_config_changes: the application or its policy probably changed.\n"
            "6. Teach IS the exception for machine learning: accept this value, and "
            "similar ones, as NORMAL. No other WAF exception applies to it. NEVER "
            "suggest it for a value with attack syntax; it opens the door to that "
            "attack. It does not train or speed up a model. Raising the strictness "
            "does not fix a false positive. The signatures stay on in every case.\n"
            "7. End with one next step. The verdict, Teach and Rebuild are the "
            "operator's clicks; link /sentinel/ml."),
        "triggers": [r"machine[- ]?learning", r"\bml\b", r"\banomaly detection\b",
                     r"\baprendizaje autom[aá]tico\b", r"\bdetecci[oó]n de anomal[ií]as\b"],
        "unless": _HOWTO,
        "wins_over": ["incident-review", "waf-triage"],
    },
    "device-performance": {
        "title": "Slow or loaded device",
        "when": "Chat questions about CPU, memory, sessions, latency, capacity or a slow "
                "device or application.",
        "tools": ["list_appliances", "device_health", "metrics_context", "list_probes",
                  "list_server_policies", "recent_alerts", "recent_jobs",
                  "recent_config_changes"],
        "guide": (
            "1. metrics_context for the appliance, and for the policy if one is "
            "named. Check the collector status first: old or missing samples say "
            "nothing about health.\n"
            "2. Judge against the 7-day average, not against a round number: 70% "
            "CPU is normal on a device that always runs at 70%.\n"
            "3. Whole device or one policy? One slow policy with a calm device "
            "points to its backend.\n"
            "4. The client round trip and the server round trip separate the "
            "network from the backend.\n"
            "5. Find what started then: recent_jobs, recent_config_changes, "
            "recent_alerts.\n"
            "6. Answer with the number, its usual value, since when, and one next "
            "check. If nothing is out of its usual range, say that."),
        "triggers": [r"\bcpu\b", r"\bmemory\b", r"\bmemoria\b", r"\bslow(ly|ness)?\b",
                     r"\blent[oa]s?\b", r"\blatenc(y|ia)\b", r"\bthroughput\b",
                     r"\bcapaci(ty|dad)\b", r"\bperformance\b", r"\brendimiento\b",
                     r"\boverload", r"\bsaturad[oa]"],
        "unless": _HOWTO,
    },
    "change-audit": {
        "title": "Configuration change review",
        "when": "Chat questions about what changed on a device, who changed it and when.",
        "tools": ["list_appliances", "recent_config_changes", "audit_events",
                  "recent_jobs", "job_detail", "sot_search", "docs_search"],
        "guide": (
            "1. recent_config_changes with the device name: every row is a real "
            "change, with the objects it touched. Its time is when SATOM noticed, "
            "not when it was edited, and harvest is how it was noticed, not who "
            "did it.\n"
            "2. audit_events and recent_jobs around that time give who did it "
            "through SATOM; job_detail shows the calls it made.\n"
            "3. A device change with no audit row and no job in the window was "
            "probably made on the device itself. Say it that way: SATOM does not "
            "know who.\n"
            "4. sot_search finds where a value is used now.\n"
            "5. Answer as a short timeline: time, what, who, through what. Keep a "
            "change apart from its supposed effect: close in time is not a "
            "cause."),
        "triggers": [r"\bwho (changed|did|edited|deleted|modified|touched)\b",
                     r"\bqui[eé]n (cambi|modific|borr|edit|toc|hizo)",
                     r"\bwhat (has )?changed\b", r"\bqu[eé] (ha )?cambi",
                     r"\b(recent|last|latest|config(uration)?) changes?\b",
                     r"\bchang(e|ed)\b.{0,30}\bconfig",
                     r"\b([uú]ltimos|recientes) cambios\b",
                     r"\bcambios (de|en|recientes|hechos)\b", r"\baudit (log|trail)\b"],
        "unless": _HOWTO,
    },
    "failed-job": {
        "title": "Failed SATOM job",
        "when": "Chat questions about a SATOM job, sync, deploy or backup that failed.",
        "tools": ["list_appliances", "recent_jobs", "job_detail", "device_health",
                  "list_probes", "audit_events", "docs_search"],
        "guide": (
            "1. recent_jobs with status failed, for the appliance if one is named, "
            "then job_detail of the one in question.\n"
            "2. Find the FIRST step that failed; the later ones usually fail "
            "because of it. Quote its error as written.\n"
            "3. Say what kind it is: the device did not answer (network, port, "
            "power), it refused the login (password, administrator, trusted "
            "hosts), or it refused the change (field, licence, build).\n"
            "4. Did it fail before or only now? The same job on other devices "
            "tells a device problem from a SATOM problem.\n"
            "5. If steps before the failure wrote to the device, say which: the "
            "device may be half changed.\n"
            "6. Answer: the failing step, the cause, what is left on the device "
            "and what to fix before running it again. You cannot run it."),
        "triggers": [r"\bjobs?\b", r"\b(sync|deploy(ment)?|backup)s?\b.{0,40}\b(fail|error)",
                     r"\bfail(ed|s|ing|ure)?\b.{0,25}\b(sync|deploy(ment)?|backup)",
                     r"\bfall[aoó]\w*.{0,30}\b(sincroniz|despliegue|respaldo|backup|sync|tarea)",
                     r"\b(sincroniz\w*|despliegue|respaldo|backup|sync|tarea)\b.{0,30}\bfall[aoó]"],
        "unless": _HOWTO,
    },
    "firmware-upgrade": {
        "title": "Firmware upgrade review",
        "when": "Chat questions about a firmware upgrade, release notes, or a known or "
                "resolved Fortinet bug.",
        "tools": ["list_appliances", "release_notes", "device_health", "recent_alerts",
                  "list_server_policies", "docs_search"],
        "guide": (
            "1. The running version is the firmware field of list_appliances. "
            "Never assume it.\n"
            "2. release_notes with product, current and target gives the "
            "difference: fixes gained, issues still open in the target, upgrade "
            "notes and the advisory verdict. Without a target, ask for one or "
            "answer for the versions SATOM holds. Name every issue in "
            "known_in_target and every finding of upgrade_advisory in the answer. "
            "vendor_text says when a finding applies: when it names a version older "
            "than the running one, say it was for older versions, not that it "
            "will happen. Give a size, a time or a number only when a result has it.\n"
            "3. Answer only from that result, with bug ids and versions. A build "
            "SATOM does not hold is unknown, not free of bugs.\n"
            "4. Relate it to this device: an issue in a feature it does not use "
            "matters less. Say which ones you could not relate.\n"
            "5. Call device_health before you answer: do not upgrade a device "
            "that is already failing.\n"
            "6. Answer: go, wait or do not, the reasons, what to test afterwards, "
            "and that a backup comes first. SATOM's upgrade page does it, not "
            "you."),
        "triggers": [r"\bfirmware\b", r"\bupgrad(e|es|ed|ing)\b", r"\brelease notes?\b",
                     r"\bnotas de (la )?versi[oó]n", r"\b(known|resolved) (issue|bug)s?\b",
                     r"\bbug id\b",
                     r"\bactualiz\w*.{0,30}(\bforti\w*|\bversi[oó]n\b|\b\d+\.\d+)"],
        # Upgrading SATOM itself is another page.
        "unless": _HOWTO + r"|\bsatom\b",
    },
    "lua-scripts": {
        "title": "Lua script",
        "when": "Chat questions about writing, reading or fixing a FortiWeb or FortiADC "
                "Lua script.",
        "tools": ["list_appliances", "list_lua_scripts", "list_server_policies",
                  "object_schema", "docs_search"],
        "guide": (
            "1. FortiWeb and FortiADC do not share events or functions. Settle "
            "which product it is before writing a line.\n"
            "2. list_lua_scripts first: a script that already does it is better "
            "than a second one.\n"
            "3. If a built-in feature of the product does the job, say so instead "
            "of writing a script.\n"
            "4. Write the smallest script, with a comment for what it matches. No "
            "passwords or keys in it, and nothing slow in an event that runs on "
            "every request.\n"
            "5. If you are not sure that a function exists on this build, say it; "
            "do not invent one.\n"
            "6. Deliver it as a proposal, and say how to test it on one policy "
            "first."),
        "triggers": [r"\blua\b"],
    },
    "daily-review": {
        "title": "Fleet check",
        "when": "Chat questions about the state of the fleet: what needs attention today.",
        "tools": ["list_appliances", "recent_alerts", "list_incidents", "recent_jobs",
                  "device_health", "list_probes", "docs_search"],
        "guide": (
            "1. In one block: list_appliances, recent_alerts, list_incidents (open) "
            "and recent_jobs (failed).\n"
            "2. device_health only for the devices those results point to.\n"
            "3. Order by consequence: a service that is down, then something that "
            "got through, then what expires soon, then failed jobs.\n"
            "4. At most 5 items: device, problem, since when, what to do. Repeated "
            "alerts of one cause are one item.\n"
            "5. A device in maintenance is not a problem. A disabled monitor or a "
            "device nobody could read is one: nobody is looking there.\n"
            "6. If nothing needs attention, say so, with what you checked."),
        "triggers": [r"\bneeds? (my |our )?attention\b", r"\banything wrong\b",
                     r"\b(daily|morning) (check|review|summary|report)\b",
                     r"\bfleet (check|status|health|summary)\b",
                     r"\b(resumen|revisi[oó]n) (del d[ií]a|diari[oa]|de la flota)\b",
                     r"\bestado de (la flota|los equipos)\b",
                     r"\bqu[eé] (hay|tengo) (que revisar|pendiente)"],
    },
    # No triggers: with no other skill, how-to is what the full prompt already
    # says (advisor.KNOWLEDGE_PROMPT). Listed for the Fortinet expert.
    "how-to": {
        "title": "How to configure it and where it is",
        "when": "Questions on how to do something, where a page or setting is, or what a "
                "field means. In the chat Scout follows it when no other skill matches.",
        "tools": ["list_appliances", "find_in_satom", "where_in_fortinet",
                  "object_schema", "api_lookup", "docs_search", "release_notes"],
        "guide": HOWTO_GUIDE,
        "triggers": [],
    },
}


def get(key: str) -> dict | None:
    return SKILLS.get(str(key or ""))


def matches(text: str) -> list[str]:
    """Every skill whose triggers match *text*."""
    low = (text or "").lower()
    hits = [k for k, s in SKILLS.items()
            if any(re.search(t, low) for t in s["triggers"])
            and not ("unless" in s and re.search(s["unless"], low))]
    beaten = {b for k in hits for b in SKILLS[k].get("wins_over", ())}
    return [k for k in hits if k not in beaten]


def pick(text: str) -> str:
    """The skill that matches *text*, or ``""`` when none or several do
    (ambiguous: the full catalog serves it better than a wrong guide)."""
    hits = matches(text)
    return hits[0] if len(hits) == 1 else ""
