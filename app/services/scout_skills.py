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
docs/user-guide.md (Scout > Skills) and in the Docs Center.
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
SKILLS: dict[str, dict] = {
    "waf-triage": {
        "title": "WAF block / false-positive triage",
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
    },
    "service-down": {
        "title": "Service down / unreachable / wrong route",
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
}


def get(key: str) -> dict | None:
    return SKILLS.get(str(key or ""))


def pick(text: str) -> str:
    """The skill whose triggers match *text*, or ``""`` when none or several
    do (ambiguous: the full catalog serves it better than a wrong guide)."""
    low = (text or "").lower()
    hits = [k for k, s in SKILLS.items()
            if any(re.search(t, low) for t in s["triggers"])]
    return hits[0] if len(hits) == 1 else ""
