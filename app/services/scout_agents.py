"""Scout -> other agents: the ``ask_agent`` tool and its registry.

Scout is the SATOM specialist. An operator's question often runs through a
device SATOM does not manage -- the Cisco core in front of a FortiWeb, the
Linux host behind a FortiADC pool. This module lets Scout put a question to
ANOTHER agent that specialises in that device (an LLM endpoint the
administrator registers under Settings -> AI -> Scout -> Agents), read the
answer, ask follow-ups, and then answer the operator itself.

Three rules hold the feature together:

* **Every word that leaves is on file.** One :class:`ScoutAgentConsult` row
  per consultation, holding the transcript AS IT WAS SENT (after redaction)
  and as it came back, with the time and outcome of every turn. A failed
  call is a turn too. The operator, and an administrator, review it under
  Scout -> Agent conversations. A transcript that only holds the successful
  turns would be a summary, not a log.
* **The operator is told.** The chat shows "Asking <agent>" live while the
  call runs, and the saved reply carries a link to the transcript. Scout is
  also told, in the tool contract, to say in its answer which agent it
  consulted and what that agent contributed. The link does not depend on the
  model obeying: it comes from the executed call, not from the prose.
* **The same boundary as a provider.** An agent outside the LAN is gated by
  "Allow external providers", its question is redacted like any outbound
  text, the export ledger gets a row, and the answer comes back to Scout
  wrapped as untrusted -- another model's text is not an instruction.

Bounded on purpose: one consultation holds at most ``max_turns`` questions
(default 4), one question at most ``MAX_QUESTION_CHARS``, and every call
counts against Scout's own tool rounds. Without the turn cap two models can
keep each other talking on a shared GPU host.

READ ONLY like the rest of Scout: an agent's answer is advice in a chat; it
has no path to SATOM's configuration or to an appliance.

Scout's built-in specialists (:mod:`scout_team`) answer through the same tool
and are filed the same way; they run on Scout's provider with SATOM's tools.
"""
from __future__ import annotations

import json
import re
import time
from datetime import datetime
from types import SimpleNamespace
from urllib.parse import urlparse

from ..extensions import db
from . import settings_store as sstore
from . import encryption
from . import advisor_providers as providers
from .advisor_providers import ProviderError
from . import ai_signin

#: The transport. A module attribute so a test can replace the wire and
#: nothing else -- the registry, the gates and the ledger still run.
_provider_send = providers.send

K_AGENTS = "ai.peer_agents"          # JSON list of agent dicts (no secrets)
TOOL_NAME = "ask_agent"
KINDS = ("ollama", "openai", "anthropic")
KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")

DEFAULT_MAX_TURNS = 4
MIN_TURNS, MAX_TURNS = 1, 8
DEFAULT_TIMEOUT_S = 120
MIN_TIMEOUT_S, MAX_TIMEOUT_S = 10, 300
MAX_QUESTION_CHARS = 6000
MAX_ANSWER_CHARS = 12000
MAX_SPECIALTY_CHARS = 300
MAX_PERSONA_CHARS = 4000

#: Sent as the agent's system prompt when the administrator leaves "Persona"
#: empty. Says who is asking and what the agent can and cannot see: an agent
#: that believes it can look at SATOM invents what it "sees".
DEFAULT_PERSONA = (
    "You are a specialist agent consulted by Scout, the operations assistant "
    "of SATOM (a Fortinet fleet-management console). Scout asks on behalf of "
    "an operator who is troubleshooting a service. Answer within your "
    "specialty, precisely and briefly, with the commands or checks you "
    "would run. Say plainly what you do not know or cannot tell from the "
    "question. You cannot see SATOM, its devices or its logs: everything you "
    "know about the situation is in Scout's messages.")


class AgentError(ValueError):
    """A refusal Scout gets back as data (unknown agent, turn cap, gate)."""


# ---------------------------------------------------------------------------
# registry -- public metadata in app_settings, the secret Fernet-encrypted
# under its own key (same pattern as the providers)
# ---------------------------------------------------------------------------

def _secret_key(key: str) -> str:
    return f"ai.agent.{key}.secret"


def _clamp(value, lo: int, hi: int, default: int) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def list_agents() -> list[dict]:
    rows = sstore.get_json(K_AGENTS, [])
    out = []
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict) or not r.get("key"):
            continue
        row = dict(r)
        row["has_secret"] = bool(sstore.get_str(_secret_key(row["key"])))
        row["max_turns"] = _clamp(row.get("max_turns"), MIN_TURNS, MAX_TURNS, DEFAULT_MAX_TURNS)
        row["timeout_s"] = _clamp(row.get("timeout_s"), MIN_TIMEOUT_S, MAX_TIMEOUT_S,
                                  DEFAULT_TIMEOUT_S)
        row["external"] = leaves_lan(row)
        row["auth"] = ai_signin.mode_of(row)
        row["auth_config"] = row.get("auth_config") if isinstance(row.get("auth_config"), dict) else {}
        out.append(row)
    return out


def get_agent(key: str) -> dict | None:
    for a in list_agents():
        if a.get("key") == key:
            return a
    return None


def _find(key: str) -> dict | None:
    """A registered agent, else a built-in specialist of that key."""
    from . import scout_team
    return get_agent(key) or scout_team.get(key)


def enabled_agents() -> list[dict]:
    return [a for a in list_agents() if a.get("enabled")]


def save_agent(*, key: str, label: str, specialty: str, kind: str, base_url: str,
               model: str, persona: str = "", api_key: str | None = None,
               connection: str | None = None, enabled: bool = True,
               max_turns=DEFAULT_MAX_TURNS, timeout_s=DEFAULT_TIMEOUT_S,
               auth: str | None = None, auth_config: dict | None = None) -> dict:
    """Create or replace one agent. Raises ValueError with an operator-facing
    message on anything that would make the agent unusable -- a registry row
    that saves fine and then fails on every question is a silent failure.

    *auth* / *auth_config*: how the agent's endpoint is signed in to, the same
    choices as a provider's (``advisor.save_provider``, :mod:`ai_signin`)."""
    key = (key or "").strip().lower()
    if not KEY_RE.match(key):
        raise ValueError("the key must be 1-48 characters: a-z, 0-9, '-' or '_', "
                         "starting with a letter or digit")
    from . import scout_team
    if key in scout_team.TEAM:
        raise ValueError(f"{key!r} is one of Scout's built-in specialists; choose another key")
    if kind not in KINDS:
        raise ValueError(f"unknown agent kind {kind!r} (one of {', '.join(KINDS)})")
    base_url = (base_url or "").strip().rstrip("/")
    try:
        parsed = urlparse(base_url)
    except ValueError:
        parsed = None
    if not parsed or parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("the base URL must be an http:// or https:// address")
    if not (model or "").strip():
        raise ValueError("the model is required (the name the endpoint serves the agent as)")
    specialty = (specialty or "").strip()
    if not specialty:
        raise ValueError("say what the agent specialises in -- Scout picks an agent by it")
    from .advisor import _check_connection
    mode = auth or ("connection" if connection else "api_key")
    if mode == "connection":
        if not (connection or "").strip():
            raise ValueError("choose the Plugin Studio connection to sign in with")
        connection = _check_connection(connection, kind, base_url)
    else:
        connection = ""
    prev = get_agent(key)
    same_mode = bool(prev) and ai_signin.mode_of(prev) == mode
    has_secret = bool(api_key) or (same_mode and bool(prev.get("has_secret")))
    cfg = ai_signin.clean(mode, auth_config, kind=kind, has_secret=has_secret)
    rows = sstore.get_json(K_AGENTS, [])
    rows = [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
    rows = [r for r in rows if r.get("key") != key]
    row = {
        "key": key, "label": (label or "").strip() or key, "kind": kind,
        "specialty": specialty[:MAX_SPECIALTY_CHARS],
        "persona": (persona or "").strip()[:MAX_PERSONA_CHARS],
        "base_url": base_url, "model": model.strip(),
        "connection": connection, "auth": mode, "auth_config": cfg,
        "enabled": bool(enabled),
        "max_turns": _clamp(max_turns, MIN_TURNS, MAX_TURNS, DEFAULT_MAX_TURNS),
        "timeout_s": _clamp(timeout_s, MIN_TIMEOUT_S, MAX_TIMEOUT_S, DEFAULT_TIMEOUT_S),
    }
    rows.append(row)
    sstore.set_json(K_AGENTS, rows)
    if mode == "connection" or (not api_key and not same_mode):
        sstore.set_str(_secret_key(key), "")
    elif api_key:
        sstore.set_str(_secret_key(key), encryption.encrypt(api_key))
    ai_signin.forget("agent:" + key)
    return get_agent(key) or row


def delete_agent(key: str) -> bool:
    rows = sstore.get_json(K_AGENTS, [])
    rows = [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
    kept = [r for r in rows if r.get("key") != key]
    sstore.set_json(K_AGENTS, kept)
    sstore.set_str(_secret_key(key), "")
    ai_signin.forget("agent:" + key)
    return len(kept) != len(rows)


def public(agent: dict) -> dict:
    """What the settings page may show: everything but the secret."""
    return {k: agent.get(k) for k in (
        "key", "label", "kind", "specialty", "persona", "base_url", "model",
        "connection", "auth", "auth_config", "enabled", "max_turns", "timeout_s",
        "has_secret", "external")}


def leaves_lan(agent: dict | None) -> bool:
    """Whether a question to *agent* crosses the LAN boundary. The same test
    as a provider's: only the base URL's host decides, never the kind."""
    from .advisor import leaves_lan as _leaves
    return _leaves(agent)


def _secret(agent: dict) -> str:
    enc = sstore.get_str(_secret_key(agent.get("key", "")), "") or ""
    if not enc:
        return ""
    try:
        return encryption.decrypt(enc)
    except Exception:  # noqa: BLE001 -- a rotated key must not crash the chat
        return ""


def _api_key(agent: dict, fresh: bool = False) -> str:
    mode = ai_signin.mode_of(agent)
    if mode in ai_signin.TOKEN_MODES:
        return ai_signin.bearer("agent:" + agent.get("key", ""), agent, _secret(agent),
                                fresh=fresh, what="agent")
    slug = (agent.get("connection") or "") if mode == "connection" else ""
    if not slug:
        return _secret(agent)
    from . import studio_connections as SC
    c = SC.get(slug)
    if c is None:
        raise ProviderError(f"the connection {slug!r} of this agent no longer exists")
    try:
        return SC.bearer(c, fresh=fresh, to=agent.get("base_url") or "")
    except SC.ConnectionError_ as exc:
        raise ProviderError(f"sign-in through the connection {slug} failed: {exc}") from None


def _send(agent: dict, *, system: str, messages: list[dict]):
    """One call to the agent's endpoint, retried once with a new login on a
    401 when it signs in (its own sign-in or a connection), as a provider is."""
    def go(fresh: bool):
        return _provider_send(agent["kind"], base_url=agent["base_url"],
                              api_key=_api_key(agent, fresh), model=agent["model"],
                              system=system, messages=messages,
                              timeout=float(agent.get("timeout_s") or DEFAULT_TIMEOUT_S))
    try:
        return go(False)
    except ProviderError as exc:
        if not (exc.status == 401
                and ai_signin.mode_of(agent) in (*ai_signin.TOKEN_MODES, "connection")):
            raise
        return go(True)


def system_for(agent: dict) -> str:
    persona = (agent.get("persona") or "").strip() or DEFAULT_PERSONA
    return persona + "\n\nYour specialty, as SATOM's administrator registered it: " + \
        (agent.get("specialty") or "")


# ---------------------------------------------------------------------------
# the tool
# ---------------------------------------------------------------------------

def tool_specs(team: bool = True, lead: str = "") -> list[dict]:
    """The ``ask_agent`` entry for Scout's tool catalog. *team* adds the
    built-in specialists except the *lead*; without them the entry exists ONLY while at least one
    registered agent is enabled. Advertising a tool with no agent behind it
    teaches the model to call into nothing (the rule ``advisor.system_prompt``
    keeps for every tool)."""
    from . import scout_team
    agents = enabled_agents()
    mates = [m for m in scout_team.roster() if m["key"] != lead] if team else []
    if not agents and not mates:
        return []

    def names(rows):
        return "; ".join(f"{a['key']} = {a['label']}: {a['specialty']}" for a in rows)
    text = "Consult another agent. "
    if mates:
        text += ("Your specialists investigate in SATOM with their own read-only "
                 "tools; tell them what to find out, on which device and in which "
                 "time window: " + names(mates) + " ")
    if agents:
        text += ("Outside agents, for expertise SATOM does not have (for example a "
                 "non-Fortinet device in the path), see ONLY your question: include "
                 "the facts they need, never credentials: " + names(agents) + " ")
    return [{
        "name": TOOL_NAME,
        "description": text + (
            "Pass consult_id from an earlier answer to ask a "
            "follow-up in the same conversation. The operator sees every "
            "consultation; in your answer, say which agent you consulted and "
            "what it contributed, and keep the final judgement yours."),
        "params": {"agent": "string (agent key)", "question": "string",
                   "consult_id": "int (optional, continues a consultation)"},
    }]


def describe_call(args: dict) -> dict:
    """What the chat shows while the call runs: which agent, and the start of
    the question. Never raises -- it labels a call, it does not validate it."""
    args = args if isinstance(args, dict) else {}
    key = str(args.get("agent") or "")
    agent = _find(key) if key else None
    return {"agent": key, "agent_label": (agent or {}).get("label") or key or "agent",
            "question": str(args.get("question") or "")[:200]}


def _now() -> str:
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def _load_consult(consult_id, *, conversation_id, agent_key):
    from ..models_advisor import ScoutAgentConsult
    try:
        cid = int(consult_id)
    except (TypeError, ValueError):
        raise AgentError("consult_id must be the number an earlier ask_agent answer returned")
    row = db.session.get(ScoutAgentConsult, cid)
    # A consultation belongs to ONE chat and ONE agent: continuing another
    # chat's thread would hand this agent a conversation it never had.
    if row is None or row.conversation_id != conversation_id:
        raise AgentError(f"there is no consultation {cid} in this conversation; "
                         "omit consult_id to start one")
    if row.agent_key != agent_key:
        raise AgentError(f"consultation {cid} is with agent {row.agent_key!r}, not {agent_key!r}")
    return row


def drain(events) -> dict:
    """The return value of an event generator, its progress ignored."""
    while True:
        try:
            next(events)
        except StopIteration as stop:
            return stop.value


def ask(args: dict, *, conversation_id: int | None, username: str) -> dict:
    """:func:`ask_events` for a caller that only wants the payload."""
    return drain(ask_events(args, {"conversation_id": conversation_id, "username": username}))


def ask_events(args: dict, ctx: dict):
    """Run one ``ask_agent`` call. RETURNS the tool payload Scout reads:
    ``{"result": {...}}`` or ``{"error": ..., "consult_id": ...}``; yields the
    progress of a built-in specialist. A refusal or a failed call is DATA for
    Scout, never an exception out of the loop.

    *ctx*: ``conversation_id``, ``username`` and, for a built-in specialist,
    Scout's ``provider``, ``is_external`` and ``streaming``. The same dict
    serves a whole Scout reply: it counts the specialists asked."""
    from ..models_advisor import AdvisorExportLog, ScoutAgentConsult
    from . import scout_team
    from .advisor import _log_request, external_allowed, redact_with_count
    from .audit import log_action

    conversation_id, username = ctx.get("conversation_id"), ctx.get("username") or ""
    args = args if isinstance(args, dict) else {}
    key = str(args.get("agent") or "").strip().lower()
    question = str(args.get("question") or "").strip()
    agent = _find(key) if key else None
    if agent is None or not agent.get("enabled"):
        names = ", ".join(a["key"] for a in scout_team.roster() + enabled_agents())
        return {"error": f"no enabled agent {key!r}; available agents: {names}"}
    if not question:
        return {"error": "the question is empty"}
    clipped = len(question) > MAX_QUESTION_CHARS
    question = question[:MAX_QUESTION_CHARS]

    builtin = agent["kind"] == scout_team.KIND
    if builtin:
        provider = ctx.get("provider")
        if not provider:
            return {"error": f"{key!r} works only inside a Scout chat"}
        if ctx.get("specialists", 0) >= scout_team.MAX_PER_REPLY:
            return {"error": "you already asked %d specialists for this reply; answer from "
                             "their reports" % scout_team.MAX_PER_REPLY}
        ctx["specialists"] = ctx.get("specialists", 0) + 1
        agent.update(model=provider.get("model"), base_url=provider.get("base_url"),
                     external=bool(ctx.get("is_external")))
    external = bool(agent.get("external"))
    if external and not external_allowed():
        return {"error": f"agent {key!r} is outside the LAN and external providers are "
                         "disabled (Settings -> AI -> Scout -> Allow external providers)"}

    try:
        if args.get("consult_id") not in (None, "", 0):
            row = _load_consult(args.get("consult_id"), conversation_id=conversation_id,
                                agent_key=key)
        else:
            row = None
    except AgentError as exc:
        return {"error": str(exc)}

    turns = row.transcript() if row is not None else []
    asked = sum(1 for t in turns if t.get("from") == "scout")
    if asked >= int(agent["max_turns"]):
        return {"error": f"consultation {row.id} reached its limit of {agent['max_turns']} "
                         "questions; answer from what the agent said, or start a new "
                         "consultation without consult_id", "consult_id": row.id}

    outbound, redactions = (redact_with_count(question) if external else (question, 0))
    if row is None:
        row = ScoutAgentConsult(
            conversation_id=conversation_id, username=username or "",
            agent_key=key, agent_label=agent.get("label") or key,
            agent_kind=agent.get("kind") or "", model=agent.get("model") or "",
            destination_host=agent.get("base_url") or "", external=external)
        db.session.add(row)

    # The history the agent gets is the transcript as it was SENT, so a
    # follow-up never re-sends an earlier question unredacted.
    messages = []
    for t in turns:
        if t.get("from") == "scout":
            messages.append({"role": "user", "content": t.get("text") or ""})
        elif t.get("from") == "agent" and not t.get("error"):
            messages.append({"role": "assistant", "content": t.get("text") or ""})
    messages.append({"role": "user", "content": outbound})

    turns.append({"from": "scout", "text": outbound, "at": _now(),
                  "redactions": redactions, "clipped": clipped})
    started = time.monotonic()
    answer, error, work = "", "", {}
    stopped = False
    try:
        if builtin:
            work = yield from scout_team.run(
                key, messages, provider=provider, is_external=external,
                streaming=bool(ctx.get("streaming")))
            answer = work["answer"]
            redactions += work["redactions"]
        else:
            reply = _send(agent, system=system_for(agent), messages=messages)
            answer = (reply.text or "").strip()
        if not answer:
            error = "the agent returned an empty reply"
    except GeneratorExit:       # the operator pressed Stop: file it, then stop
        error, stopped = "stopped by the operator", True
    except ProviderError as exc:
        error = str(exc) or "the agent call failed"
    except Exception as exc:  # noqa: BLE001 -- recorded, never raised into the chat
        error = f"{type(exc).__name__}: {exc}"
    ms = int((time.monotonic() - started) * 1000)
    answer_clipped = len(answer) > MAX_ANSWER_CHARS
    answer = answer[:MAX_ANSWER_CHARS]
    turns.append({"from": "agent", "text": answer, "at": _now(), "duration_ms": ms,
                  "error": error[:400], "clipped": answer_clipped,
                  "tools": [t["tool"] for t in work.get("tools", ())]})

    row.transcript_json = json.dumps(turns, ensure_ascii=False)
    row.turns = sum(1 for t in turns if t.get("from") == "scout")
    row.duration_ms = int(row.duration_ms or 0) + ms
    row.redaction_count = int(row.redaction_count or 0) + redactions
    row.ok = not error and all(not t.get("error") for t in turns if t.get("from") == "agent")
    row.error = error[:400] if error else (row.error or "")
    row.updated_at = datetime.utcnow()
    db.session.commit()

    if builtin:     # model calls of their own: one ledger row, like a Scout exchange
        _log_request(conv=SimpleNamespace(id=conversation_id), message_id=None,
                     username=username, provider=provider, is_external=external,
                     started=started, result_prompt=work.get("prompt_tokens"),
                     result_completion=work.get("completion_tokens"),
                     rounds=work.get("rounds", 0), ncalls=len(work.get("tools", ())),
                     ok=not error, error=("%s: %s" % (key, error)) if error else "",
                     bytes_sent=work.get("bytes_sent", 0), redactions=redactions)
    if external:
        try:
            db.session.add(AdvisorExportLog(
                conversation_id=conversation_id, username=username or "",
                provider_key="agent:" + key, provider_kind="agent:" + (agent.get("kind") or ""),
                destination_host=agent.get("base_url") or "",
                bytes_sent=work.get("bytes_sent") or sum(
                    len(m["content"].encode()) for m in messages),
                redaction_count=redactions,
                summary=("ask_agent %s: %s" % (key, outbound))[:280]))
            db.session.commit()
        except Exception:  # noqa: BLE001 -- the ledger must not sink the answer
            db.session.rollback()
    try:
        log_action("scout.agent_ask", target=key,
                   extra={"consult_id": row.id, "conversation_id": conversation_id,
                          "turn": row.turns, "external": external, "ok": not error,
                          "redactions": redactions, "duration_ms": ms,
                          "error": error[:200]})
    except Exception:  # noqa: BLE001
        db.session.rollback()

    if stopped:
        raise GeneratorExit
    if error:
        return {"error": f"agent {key!r} did not answer: {error}", "consult_id": row.id}
    return {"result": {
        "agent": key, "agent_label": row.agent_label, "consult_id": row.id,
        "turn": row.turns, "turns_left": max(0, int(agent["max_turns"]) - row.turns),
        "answer": answer + (" ... [TRUNCATED by SATOM]" if answer_clipped else ""),
        "reminder": ("Tell the operator you consulted %s and what it contributed; "
                     "pass consult_id=%d to ask a follow-up." % (row.agent_label, row.id)),
    }}


def test_agent(agent: dict) -> tuple[bool, str]:
    """Settings -> Test: one short question, nothing saved but the audit row
    the caller writes. Applies the external gate like a real question."""
    from .advisor import external_allowed
    if leaves_lan(agent) and not external_allowed():
        return False, ("the agent is outside the LAN and external providers are disabled "
                       "(Allow external providers)")
    try:
        reply = _send(agent, system=system_for(agent),
                      messages=[{"role": "user", "content":
                                 "Connection test from SATOM. Reply with one short sentence "
                                 "saying what you specialise in."}])
    except ProviderError as exc:
        return False, str(exc) or "the call failed"
    text = (reply.text or "").strip()
    if not text:
        return False, "the agent returned an empty reply"
    return True, text[:300] + signin_note(agent)


def signin_note(agent: dict) -> str:
    """" -- token kept N s (from ...)" for an agent that signs in, else ""."""
    note = ai_signin.lifetime_note("agent:" + agent.get("key", ""), agent)
    return (" -- session lifetime: " + note) if note else ""


# ---------------------------------------------------------------------------
# review
# ---------------------------------------------------------------------------

def visible_consults(user, *, conversation_id: int | None = None, limit: int = 200):
    """Consultations *user* may read: their own, or every one for a user who
    can manage users (the same rule as the conversations themselves)."""
    from ..models import Permission
    from ..models_advisor import ScoutAgentConsult
    q = ScoutAgentConsult.query
    if not user.can(Permission.USER_MANAGE):
        q = q.filter(ScoutAgentConsult.username == user.username)
    if conversation_id:
        q = q.filter(ScoutAgentConsult.conversation_id == int(conversation_id))
    return q.order_by(ScoutAgentConsult.id.desc()).limit(limit).all()


def visible_consult(user, consult_id: int):
    from ..models import Permission
    from ..models_advisor import ScoutAgentConsult
    row = db.session.get(ScoutAgentConsult, int(consult_id))
    if row is None:
        return None
    if row.username != user.username and not user.can(Permission.USER_MANAGE):
        return None
    return row
