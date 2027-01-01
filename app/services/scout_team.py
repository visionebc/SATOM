"""Scout's built-in specialists: Scout leads, they investigate.

A SECURITY question (one that touches a skill of :data:`SECURITY_LEAD`) is led by
Sentinel instead: the same chat loop answers as Sentinel, with Sentinel's
procedures, and asks the other four. It is a role of the loop, not an agent that
calls agents: the rule that a specialist cannot ask another one stands.

Scout answers a question of ONE kind itself, with that kind's skill
(:mod:`scout_skills`). A question that crosses several kinds matches no single
skill; there Scout may hand each line of work to the specialist that owns it
and judge the reports. Same tool as the agents an administrator registers
(``ask_agent``, :mod:`scout_agents`), same transcript, with two differences:

* a specialist runs on Scout's OWN provider, so there is nothing to register
  and nothing new leaves the LAN;
* it has SATOM's read-only tools, run as the operator who asked: the ADOM, the
  permissions and the redaction are the ones of the chat.

A specialist reports to Scout, never to the operator. It cannot write, cannot
ask another agent and cannot file a proposal: only Scout's reply is parsed for
one. Bounded: :data:`MAX_ROUNDS` tool rounds per question and
:data:`MAX_PER_REPLY` questions in one Scout reply, because every round is a
model call on what is usually one shared GPU.
"""
from __future__ import annotations

import json

from . import scout_skills

KIND = "builtin"
MAX_ROUNDS = 4
MAX_PER_REPLY = 4
MAX_TURNS = 4

#: Who leads a question that touches one of its skills.
SECURITY_LEAD = "sentinel"

#: The order is the order of the roster and of the Settings page.
TEAM: dict[str, dict] = {
    "sentinel": {
        "label": "Sentinel",
        "does": "Security incidents and machine learning detections: what an attacker "
                "tried, what got through, whether the models protect, and whether the "
                "source is or should be blocked.",
        "skills": ["incident-review", "ml-review", "ip-blocking"]},
    "waf-analyst": {
        "label": "WAF analyst",
        "does": "WAF decisions: false positives, exceptions and Lua scripts.",
        "skills": ["waf-triage", "lua-scripts"]},
    "network-analyst": {
        "label": "Network analyst",
        "does": "Reachability and load: which layer fails, the route taken, and "
                "whether a device is slow or saturated.",
        "skills": ["service-down", "device-performance"]},
    "change-analyst": {
        "label": "Change analyst",
        "does": "What changed, who changed it and when, and why a SATOM job failed.",
        "skills": ["change-audit", "failed-job"]},
    "fortinet-expert": {
        "label": "Fortinet expert",
        "does": "How to configure it on this exact build, where the menu is, and "
                "what a firmware upgrade fixes or breaks.",
        "skills": ["how-to", "firmware-upgrade"]},
}

LEAD_PROMPT = (
    "\n\nYou lead a team of specialists (ask_agent). Answer yourself whenever a "
    "few tool calls settle the question. When it needs several independent "
    "investigations, give each one to the specialist that owns it, all in the "
    "same tool block, with the device names, addresses and time window it "
    "needs. Then compare the reports: if two disagree, check that point "
    "yourself. The specialists do not see each other or this chat, and the "
    "answer to the operator is yours.")


def owners(skills: list[str]) -> list[str]:
    """The specialists that own *skills*, in team order."""
    return [k for k, a in TEAM.items() if set(a["skills"]) & set(skills)]


def leader(skills: list[str]) -> str:
    """The specialist that leads a question of these *skills*; "" = Scout."""
    return SECURITY_LEAD if SECURITY_LEAD in owners(skills) else ""


def briefing(lead: str, skills: list[str]) -> str:
    """The lead's own procedures among *skills*, for a question that has several."""
    return "".join("\n\nProcedure for a %s:\n%s" % (scout_skills.SKILLS[s]["title"],
                                                    scout_skills.SKILLS[s]["guide"])
                   for s in skills if lead and s in TEAM[lead]["skills"])


def lead_prompt(skills: list[str]) -> str:
    """How the lead works, Scout or Sentinel. When the question matched the skills of two or more
    specialists they are named: measured 2026-12-28, gpt-oss:120b given only the
    general rule never delegated and ran out of rounds doing it all alone."""
    lead = leader(skills)
    keys = [k for k in owners(skills) if k != lead]
    text = LEAD_PROMPT
    if lead:
        text = ("\n\nThis is a security question, so you answer it as %s, who leads the "
                "team for security. Investigate that part yourself." % TEAM[lead]["label"]) + text
    if len(keys) < (1 if lead else 2):
        return text
    # The lead's own look goes in the same block: told only to investigate its
    # part, gpt-oss:120b handed the attack to another specialist (2026-12-28).
    # tools[1] is the first read of a skill, after list_appliances.
    own = [{"tool": scout_skills.SKILLS[s]["tools"][1], "args": {}}
           for s in skills if lead and s in TEAM[lead]["skills"]]
    return text + (
        "\n\nTHIS question touches the field of: %s. Your first reply is one tool "
        "block with %sone ask_agent call for each of them (and for any other "
        "specialist it needs), each asking only for its own part:\n%s"
        % (", ".join(keys), "your own look at the security part and " if own else "", json.dumps(
            own + [{"tool": "ask_agent", "args": {"agent": k, "question": "..."}} for k in keys])))


def get(key: str) -> dict | None:
    """The specialist as an ``ask_agent`` agent row, or None."""
    a = TEAM.get(key or "")
    if a is None:
        return None
    return {"key": key, "label": a["label"], "specialty": a["does"], "kind": KIND,
            "enabled": True, "max_turns": MAX_TURNS}


def roster() -> list[dict]:
    return [get(k) for k in TEAM]


def tools_of(key: str) -> list[str]:
    """Every tool its skills name, once, in the order they name them."""
    return list(dict.fromkeys(
        t for s in TEAM[key]["skills"] for t in scout_skills.SKILLS[s]["tools"]))


def system_for(key: str) -> str:
    from . import advisor as A
    a = TEAM[key]
    lines = [f"- {t}({', '.join(A.TOOLS[t]['params'])}): {A.TOOLS[t]['description']}"
             for t in tools_of(key)]
    guides = ["\n\nProcedure for a %s:\n%s" % (scout_skills.SKILLS[s]["title"],
                                               scout_skills.SKILLS[s]["guide"])
              for s in a["skills"]]
    return (
        "You are the %s of SATOM, a Fortinet fleet-management console. You work "
        "for Scout, its lead assistant, who sends you one question on behalf of "
        "an operator. Your field: %s\n\n"
        "Investigate with your tools and report to Scout in at most 12 lines: "
        "the finding, the evidence for it (names, times, numbers), and what you "
        "could not check. Missing data is not health. If the question is "
        "outside your field, say so in one line. You are READ-ONLY and you "
        "never change anything; when a change is warranted, describe it and "
        "Scout will propose it.\n\n%s" % (a["label"], a["does"], A.UNTRUSTED_RULE)
        + A.TOOLS_PROMPT + "\n".join(lines) + "".join(guides))


def run(key: str, messages: list[dict], *, provider: dict, is_external: bool,
        streaming: bool):
    """One question to one specialist. A generator: yields the ``status`` and
    ``heartbeat`` events of its work (a silent minute would let a proxy cut the
    chat) and RETURNS ``{answer, tools, rounds, prompt_tokens,
    completion_tokens, redactions, bytes_sent}``. ProviderError propagates."""
    from . import advisor as A
    system, history = system_for(key), list(messages)
    out = {"answer": "", "tools": [], "rounds": 0, "prompt_tokens": None,
           "completion_tokens": None, "redactions": 0,
           "bytes_sent": sum(len(m["content"].encode()) for m in history)}
    spent = nudged = False
    while True:
        result = None
        for kind, val in A._one_round(provider, system, history, streaming=streaming):
            if kind == "heartbeat":
                yield ("heartbeat", None)
            elif kind == "done":
                result = val
        text = (result.text or "") if result else ""
        if result:
            out["prompt_tokens"] = A._add_tokens(out["prompt_tokens"], result.prompt_tokens)
            out["completion_tokens"] = A._add_tokens(out["completion_tokens"],
                                                     result.completion_tokens)
        calls = A.extract_tool_calls(text)
        # Once: an empty reply (a reasoning model that stopped after thinking)
        # or a call that was only announced, as in Scout's own loop.
        if not calls and not nudged and (not text.strip() or A.announced_call(text)):
            nudged = True
            history += A.nudge(text) if text.strip() else []
            continue
        if not calls:
            out["answer"] = text.strip()
            return out
        if spent:       # asked again after being told to answer: no report
            return out
        history.append({"role": "assistant", "content": "```" + A.TOOL_FENCE + "\n"
                        + json.dumps(calls, ensure_ascii=False) + "\n```"})
        if out["rounds"] >= MAX_ROUNDS:
            spent = True
            history.append({"role": "user", "content": A.BUDGET_SPENT_PROMPT})
            continue
        out["rounds"] += 1
        blocks = []
        for c in calls:
            yield ("status", {"phase": "tool", "tool": c["tool"], "state": "running"})
            # TOOLS only: a specialist that could call ask_agent would let two
            # models keep each other talking.
            payload = (A.call_tool(c["tool"], c["args"]) if c["tool"] in A.TOOLS
                       else {"error": "%s is not one of your tools" % c["tool"]})
            body = A._tool_result_text(c["tool"], c["args"], payload)
            if is_external:
                body, n = A.redact_with_count(body)
                out["redactions"] += n
            blocks.append(A.wrap_untrusted("tool result: " + c["tool"], body))
            ok = "error" not in payload
            out["tools"].append({"tool": c["tool"], "ok": ok})
            yield ("status", {"phase": "tool", "tool": c["tool"], "state": "done", "ok": ok})
        history.append({"role": "user", "content": "\n\n".join(blocks)})
        out["bytes_sent"] += len(history[-1]["content"].encode())


__all__ = ["KIND", "LEAD_PROMPT", "MAX_PER_REPLY", "MAX_ROUNDS", "SECURITY_LEAD", "TEAM",
           "briefing", "get", "lead_prompt", "leader", "owners", "roster", "run", "system_for", "tools_of"]
