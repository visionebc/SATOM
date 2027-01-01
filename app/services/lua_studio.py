"""Lua Script Studio — lint, analyse and (dry-run) deploy Lua for FortiWeb/ADC.

Nothing here EXECUTES a device script. Linting is ``luac -p`` (parse only) over
the Lua inside the ``when EVENT { … }`` blocks, so the worst a pasted script can do
is fail to compile. Analysis is a static pass
over the source against a curated API dictionary — it summarises what the script
touches (request/response, headers, URL, pools…) and flags likely mistakes.
Deploy builds the versioned scripting-endpoint request and is DRY-RUN by default;
a real push needs config_write + an explicit confirm at the view layer.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from typing import Any


# luac5.4 is installed in the container (apt lua5.4); fall back to any luac.
def _luac_bin() -> str | None:
    for cand in ("luac5.4", "luac5.3", "luac5.1", "luac"):
        p = shutil.which(cand)
        if p:
            return p
    return None


_LUAC_ERR = re.compile(r":(\d+):\s*(.*)$")


_LUA_SKIP = re.compile(r"--\[\[.*?\]\]|--[^\n]*|\[\[.*?\]\]|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.S)
_EVENT = re.compile(r"\bwhen\s+([A-Za-z_]+)([^{\n]*)\{")


def _blank(code: str) -> str:
    """The code with strings and comments blanked, every position and line kept."""
    return _LUA_SKIP.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), code)


def _events_to_lua(code: str) -> tuple[str, list[dict[str, Any]]]:
    """Both products write Lua inside ``when EVENT { … }`` blocks, which luac cannot
    read. Turn each block into a function, line by line, so luac checks the Lua in it."""
    blank = _blank(code)
    out, pos, found = [], 0, 0
    while m := _EVENT.search(blank, pos):
        depth, end = 1, m.end()
        while end < len(blank) and depth:
            depth += {"{": 1, "}": -1}.get(blank[end], 0)
            end += 1
        line = blank.count("\n", 0, m.start()) + 1
        if depth:
            return code, [{"line": line, "message": f"the {m.group(1)} block is never closed"}]
        out += [code[pos:m.start()], f"local function {m.group(1)}() ", code[m.end():end - 1], " end"]
        pos, found = end, found + 1
    if not found:
        return code, [{"line": 0, "message": "no event block found: write the code inside "
                                             "when HTTP_REQUEST { … } or when HTTP_RESPONSE { … }"}]
    return "".join(out) + code[pos:], []


def lint(code: str, target: str = "fortiweb") -> dict[str, Any]:
    """Parse-check a device script. Returns {ok, errors:[{line,message}], engine}.

    Uses ``luac -p``, which compiles WITHOUT running. It checks the Lua syntax, not
    that a function exists on the device: ``analyze`` names the unknown calls.
    """
    binp = _luac_bin()
    if not binp:
        return {"ok": False, "engine": None,
                "errors": [{"line": 0, "message": "luac not available on server"}]}
    if not (code or "").strip():
        return {"ok": False, "engine": os.path.basename(binp),
                "errors": [{"line": 0, "message": "empty script"}]}
    code, errors = _events_to_lua(code)
    if errors:
        return {"ok": False, "engine": os.path.basename(binp), "errors": errors}
    tmp = tempfile.NamedTemporaryFile("w", suffix=".lua", delete=False, encoding="utf-8")
    try:
        tmp.write(code)
        tmp.close()
        proc = subprocess.run(
            [binp, "-p", tmp.name], capture_output=True, text=True, timeout=10)
        if proc.returncode == 0:
            return {"ok": True, "engine": os.path.basename(binp), "errors": []}
        errors = []
        for ln in (proc.stderr or "").splitlines():
            m = _LUAC_ERR.search(ln)
            if m:
                errors.append({"line": int(m.group(1)), "message": m.group(2).strip()})
            elif ln.strip():
                errors.append({"line": 0, "message": ln.strip()})
        if not errors:
            errors = [{"line": 0, "message": "parse failed"}]
        return {"ok": False, "engine": os.path.basename(binp), "errors": errors}
    except subprocess.TimeoutExpired:
        return {"ok": False, "engine": os.path.basename(binp),
                "errors": [{"line": 0, "message": "luac timed out"}]}
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass


# --- Curated scripting API dictionaries -------------------------------------
# token -> human phrase. FortiWeb "Web Scripting" and FortiADC "Scripting" both
# expose a Lua API; these are the load-bearing globals/objects the operator asks
# about. Matched as whole words; unknown calls are reported separately.
# FortiWeb: the 8.0 Script Reference Guide; every call the examples use was run on
# 7.6.8 and 8.0.8 (2026-12-28). FortiADC: the 7.6 scripting manual and the factory
# scripts of fortiadc10.
_FORTIWEB_API = {
    "RULE_INIT": "runs once when the script loads",
    "HTTP_REQUEST": "hooks the HTTP request event",
    "HTTP_RESPONSE": "hooks the HTTP response event",
    "HTTP_DATA_REQUEST": "hooks the request body",
    "HTTP_DATA_RESPONSE": "hooks the response body",
    "HTTP:header": "reads a header (a list of values)",
    "HTTP:headers": "reads every header",
    "HTTP:set_header": "sets a header (a list of values)",
    "HTTP:add_header": "adds a header",
    "HTTP:del_header": "removes a header",
    "HTTP:replace_header": "rewrites a header by pattern",
    "HTTP:cookie": "reads a cookie",
    "HTTP:cookies": "reads every cookie",
    "HTTP:arg": "reads a query argument",
    "HTTP:args": "reads every query argument",
    "HTTP:host": "reads the host",
    "HTTP:url": "reads the URL, already decoded",
    "HTTP:path": "reads the path",
    "HTTP:method": "reads the HTTP method",
    "HTTP:version": "reads the HTTP version",
    "HTTP:content_type": "reads the content type",
    "HTTP:is_https": "asks whether the client used HTTPS",
    "HTTP:status": "reads the response status",
    "HTTP:set_path": "rewrites the path",
    "HTTP:set_query": "rewrites the query",
    "HTTP:set_url": "rewrites the URL",
    "HTTP:set_method": "changes the method",
    "HTTP:set_status": "changes the response status",
    "HTTP:collect": "collects the body",
    "HTTP:body": "reads the body",
    "HTTP:set_body": "replaces the body",
    "HTTP:redirect": "redirects the client",
    "HTTP:reply": "answers the client without the back-end",
    "HTTP:close": "ends the transaction",
    "HTTP:skip_waf": "skips the WAF checks",
    "IP:client_addr": "reads the client IP",
    "IP:remote_addr": "reads the remote IP",
    "IP:local_addr": "reads the local IP",
    "TCP:client_port": "reads the client port",
    "ip.addr": "parses an IP address",
    "ip.eq": "compares IP addresses",
    "ip.geo": "looks up the country of an IP",
    "ip.geo_code": "looks up the country code of an IP",
    "ip.reputation": "looks up the reputation of an IP",
    "debug": "writes a debug message",
}
_FORTIADC_API = {
    "RULE_INIT": "runs once when the script loads",
    "HTTP_REQUEST": "hooks the HTTP request event",
    "HTTP_RESPONSE": "hooks the HTTP response event",
    "HTTP_DATA_REQUEST": "hooks the request body",
    "HTTP_DATA_RESPONSE": "hooks the response body",
    "HTTP:header_get_value": "reads an HTTP header",
    "HTTP:header_get_values": "reads every value of a header",
    "HTTP:header_insert": "adds an HTTP header",
    "HTTP:header_replace": "replaces an HTTP header",
    "HTTP:header_remove": "removes an HTTP header",
    "HTTP:cookie": "reads or changes a cookie",
    "HTTP:method_get": "reads the HTTP method",
    "HTTP:uri_get": "reads the request URI",
    "HTTP:uri_set": "rewrites the request URI",
    "HTTP:path_get": "reads the path",
    "HTTP:path_set": "rewrites the path",
    "HTTP:query_get": "reads the query",
    "HTTP:status_code_get": "reads the response status",
    "HTTP:collect": "collects the body",
    "HTTP:payload": "reads or changes the body",
    "HTTP:redirect": "redirects the client",
    "HTTP:respond": "answers the client without the back-end",
    "HTTP:close": "closes the connection",
    "HTTP:client_addr": "reads the client IP",
    "IP:client_addr": "reads the client IP",
    "LB:routing": "selects a content routing",
    "TCP:reject": "rejects the connection",
    "cmp_addr": "compares an IP with an address group",
    "class_match": "matches a value against a list",
    "class_search": "searches a list for a value",
    "debug": "writes a debug message",
    "log": "writes a log message",
}

_HOOK_HINTS = {
    "fortiweb": ("Runs in event blocks (HTTP_REQUEST / HTTP_RESPONSE) of a Server Policy; "
                 "bind it through the policy's scripting list. There is no os, io or "
                 "require on the device."),
    "fortiadc": ("FortiADC Scripting binds to a Virtual Server; use HTTP_REQUEST "
                 "/ HTTP_RESPONSE event blocks."),
}


_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_CALL = re.compile(r"(?<![\w.:])([A-Za-z_][\w.]*(?::\w+)?)\s*[({]")


def analyze(code: str, target: str = "fortiweb") -> dict[str, Any]:
    """Static analysis: what the script does + likely errors. Never executes."""
    api = _FORTIADC_API if target == "fortiadc" else _FORTIWEB_API
    src = code or ""
    lines = src.splitlines()

    # 1. What it does — curated API tokens present.
    does: list[str] = []
    present = set()
    for token, phrase in api.items():
        if re.search(r"(?<![\w:.])" + re.escape(token) + r"\b", src):
            does.append(phrase)
            present.add(token)

    # 2. Called functions not in the known API (info, not an error).
    bare = _blank(src)
    called = set(m.group(1) for m in _CALL.finditer(bare))
    called -= set(re.findall(r"\bfunction\s+(\w+)", bare)) | set(re.findall(r"\bwhen\s+(\w+)", bare))
    lua_builtin = {"print", "pairs", "ipairs", "tostring", "tonumber", "type",
                   "string", "table", "math", "os", "io", "pcall", "error",
                   "assert", "next", "select", "setmetatable", "getmetatable",
                   "rawget", "rawset", "require", "unpack", "function", "if", "elseif",
                   "while", "until", "and", "or", "not", "return", "in"}
    unknown_calls = sorted(
        c for c in called
        if c.split(".")[0] not in lua_builtin
        and c not in present
        and (":" not in c or c.split(":")[0].isupper())   # ua:lower() is a string method
    )

    # 3. Heuristic warnings (cheap, complements the luac parse pass).
    warnings: list[dict[str, Any]] = []
    open_kw = len(re.findall(r"\b(?:function|if|do)\b", bare))
    end_kw = len(re.findall(r"\bend\b", bare))
    if open_kw > end_kw:
        warnings.append({"line": 0,
                         "message": f"{open_kw} block opener(s) vs {end_kw} 'end' "
                                    "— a block may be unterminated"})
    for i, ln in enumerate(bare.splitlines(), 1):
        if re.search(r"[^=<>~]=[^=]", ln) and re.search(r"\bif\b|\bwhile\b", ln) \
                and "==" not in ln:
            warnings.append({"line": i,
                             "message": "assignment '=' inside a condition — "
                                        "did you mean '=='?"})
        if "os.execute" in ln or "io.popen" in ln:
            warnings.append({"line": i,
                             "message": "os.execute/io.popen is unusual in device "
                                        "scripting and often unsupported"})

    return {
        "target": target,
        "does": does,
        "unknown_calls": unknown_calls,
        "warnings": warnings,
        "line_count": len(lines),
        "hint": _HOOK_HINTS.get(target, ""),
        "api_used": sorted(present),
    }


# --- Deploy (dry-run default) ----------------------------------------------
# Logical scripting endpoints, resolved through the registry loader per product.
_SCRIPTING_LOGICAL = {
    "fortiweb": "policy_scripting",   # cmdb/server-policy/scripting
    # ``system_script`` was never a FortiADC entity: the registry has no such
    # name, so every real push died on a KeyError. The scripting objects live
    # in ``/api/system_scripting`` (52 rows on fortiadc10, 7.6.7 build0676:
    # ``{mkey, script, type, file}``, measured 2026-10-12).
    "fortiadc": "system_scripting",
}
# FortiADC carries the source in the object (``script``). FortiWeb keeps it in a file:
# ``PUT policy/policy.scripting.text?name=`` {text}, then the cmdb row that names it
# (measured on 7.6.8 and 8.0.8, 2026-12-28).
_CONTENT_FIELD = {"fortiweb": "scripting-name", "fortiadc": "script"}
#: The object key field: FortiADC names every object ``mkey``.
_NAME_FIELD = {"fortiweb": "name", "fortiadc": "mkey"}
#: The FortiADC script type the editor writes (every measured row of an
#: HTTP-event script carries ``type: HTTP``; Lua Studio's ADC dialect is the
#: ``when HTTP_REQUEST {…}`` event block).
_ADC_SCRIPT_TYPE = "HTTP"


def deploy_plan(script, code: str) -> dict[str, Any]:
    """Build the request that a deploy WOULD send (pure — no device I/O)."""
    target = script.target
    logical = _SCRIPTING_LOGICAL.get(target, "")
    field = _CONTENT_FIELD.get(target, "content")
    body = {_NAME_FIELD.get(target, "name"): script.deploy_object or script.name,
            field: code}
    if target == "fortiadc":
        body["type"] = _ADC_SCRIPT_TYPE
    else:
        body[field] = body["name"]
    return {
        "target": target,
        "logical": logical,
        "method": "POST/PUT",
        "content_field": field,
        "body_preview": body,
        "verified": target == "fortiadc",
        **({} if target == "fortiadc" else {"text": code}),
        "note": ("FortiADC: the scripting object's fields were measured on "
                 "7.6.7; a real push is re-read and compared on the device."
                 if target == "fortiadc" else
                 "FortiWeb: the source goes first as a file (policy.scripting.text), "
                 "then the object that names it. A script with a syntax error is "
                 "refused there; binding its name anyway stops the policy listening."),
    }


def deploy(script, code: str, appliance, *, dry_run: bool = True) -> dict[str, Any]:
    """Push the script to the device via the versioned scripting endpoint.

    dry_run=True (default) returns the plan only. A real push resolves a client
    for the appliance and POSTs the scripting object; any device error is
    surfaced, never swallowed.
    """
    plan = deploy_plan(script, code)
    if dry_run:
        plan["dry_run"] = True
        return plan
    if appliance is None:
        # Never let "no target" read as a successful push.
        return {**plan, "dry_run": True,
                "error": "no target appliance -- nothing was pushed"}
    if script.target != "fortiadc" or getattr(appliance, "kind", "") != "fortiadc":
        # The FortiWeb client has no ``create``: this branch used to send
        # NOTHING and still answer "deployed" (``device_response: "None"``),
        # and the view stamped the script deployed. A FortiWeb script is a
        # file object (``policy.scripting.text`` then the cmdb row — the WAF
        # artifacts path), not a cmdb body Lua Studio could write. Said, not
        # faked.
        return {**plan, "dry_run": False,
                "error": ("nothing was pushed: Lua Studio deploys FortiADC scripts "
                          "only — a FortiWeb script is uploaded as a file through "
                          "the policy's Scripting artifact")}
    try:
        from ..clients import client_for
        from . import device_verify
        client = client_for(appliance)
        body = plan["body_preview"]
        name = str(body.get("mkey") or "")
        # Create, or update the object of that name: a POST over an existing
        # mkey is refused by the box, so the pre-read decides the verb.
        rows, err = client.list_with_error(plan["logical"])
        exists = any(isinstance(r, dict) and str(r.get("mkey")) == name for r in rows)
        if err:
            return {**plan, "dry_run": False, "pre_read_error": err,
                    "error": f"pre-read failed, nothing was pushed: {err}"}
        if exists:
            resp, op = client.update(plan["logical"], name, body), "update"
        else:
            resp, op = client.create(plan["logical"], body), "create"
        # Verified by identity (the object of that name, of that type), not
        # by content: the box may re-flow a script body (line endings,
        # trailing blanks) and a byte compare would fail a deploy that
        # landed. The whole body still goes in, so the cache gets the row.
        v = device_verify.adc_after_write(appliance, client, op,
                                          logical=plan["logical"], mkey=name, sent=body,
                                          compare=("mkey", "type"))
        out = {**plan, "dry_run": False, "device_response": str(resp)[:400],
               "pre_read_error": err, "operation": op, "verify": v}
        if device_verify.failed(v):
            out["error"] = device_verify.label(v)
        return out
    except Exception as exc:  # noqa: BLE001 — surface, do not swallow
        return {**plan, "dry_run": False, "error": f"{type(exc).__name__}: {exc}"}
