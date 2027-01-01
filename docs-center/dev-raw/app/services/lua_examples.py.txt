"""Lua Studio — a catalog of example device scripts.

Grouped by GROUP/SUBGROUP and TARGET (fortiweb / fortiadc). Each example is a
complete script the operator can insert into the editor and adapt, written in the
``when EVENT { … }`` blocks both products run.

  * FortiWeb: every example ran with real traffic on 7.6.8 and 8.0.8 (2026-12-28).
  * FortiADC: written from the 7.6 scripting manual and the factory scripts; not run,
    the lab units have no licence.

Every call is in ``lua_studio._FORTIWEB_API`` / ``_FORTIADC_API``, so the analyser
never reports ``unknown_calls`` (tests/test_lua_examples.py).

Pure data — no Flask, no DB. Served as a JSON island to the editor by
``views.lua_studio``.

Schema per entry: id, target, group, subgroup, category(==group), title,
name(==title), description, tags, code. ``group``/``category`` and
``title``/``name`` are duplicated so the UI can read either key.
"""
from __future__ import annotations

from typing import Any


def _ex(id, target, group, subgroup, title, description, tags, code):
    """Build one example dict, mirroring group->category and title->name."""
    return {
        "id": id,
        "target": target,
        "group": group,
        "subgroup": subgroup,
        "category": group,      # backward-compat alias
        "title": title,
        "name": title,          # backward-compat alias
        "description": description,
        "tags": tags,
        "code": code,
    }


_EXAMPLES: list[dict[str, Any]] = [

    # ============================================================
    # FortiWeb — Headers / Response headers
    # ============================================================
    _ex(
        "fw_add_security_headers", "fortiweb", "Headers", "Response headers",
        "Add security response headers",
        "Injects HSTS, X-Content-Type-Options, X-Frame-Options and a referrer "
        "policy into every response.",
        ["hsts", "security", "headers", "hardening"],
        """-- Add hardening headers to every response
when HTTP_RESPONSE {
  HTTP:set_header("Strict-Transport-Security", { "max-age=31536000; includeSubDomains" })
  HTTP:set_header("X-Content-Type-Options", { "nosniff" })
  HTTP:set_header("X-Frame-Options", { "SAMEORIGIN" })
  HTTP:set_header("Referrer-Policy", { "no-referrer-when-downgrade" })
}""",
    ),
    _ex(
        "fw_hide_backend", "fortiweb", "Headers", "Response headers",
        "Hide back-end fingerprint headers",
        "Removes Server / X-Powered-By / X-AspNet-Version so the response no "
        "longer advertises the back-end stack.",
        ["fingerprint", "server", "security", "headers"],
        """-- Remove the headers that name the back-end software
when HTTP_RESPONSE {
  HTTP:del_header("Server")
  HTTP:del_header("X-Powered-By")
  HTTP:del_header("X-AspNet-Version")
}""",
    ),
    _ex(
        "fw_no_store_admin", "fortiweb", "Headers", "Response headers",
        "No-store cache headers on /admin",
        "Forces browsers not to cache sensitive admin responses.",
        ["cache-control", "admin", "no-store", "headers"],
        """-- Prevent caching of admin pages
when HTTP_RESPONSE {
  if HTTP:path():find("^/admin") then
    HTTP:set_header("Cache-Control", { "no-store, max-age=0" })
    HTTP:set_header("Pragma", { "no-cache" })
  end
}""",
    ),
    _ex(
        "fw_csp_header", "fortiweb", "Headers", "Response headers",
        "Set a Content-Security-Policy",
        "Adds a restrictive CSP that only allows same-origin scripts and styles.",
        ["csp", "content-security-policy", "xss", "headers"],
        """-- Restrictive Content-Security-Policy
when HTTP_RESPONSE {
  HTTP:set_header("Content-Security-Policy",
    { "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'" })
}""",
    ),
    _ex(
        "fw_cors_api", "fortiweb", "Headers", "Response headers",
        "CORS headers for the API path",
        "Adds Access-Control-* response headers, but only for requests under "
        "/api so the rest of the site stays same-origin.",
        ["cors", "api", "access-control", "headers"],
        """-- Emit CORS headers only for /api responses
when HTTP_RESPONSE {
  if HTTP:path():find("^/api/") then
    HTTP:set_header("Access-Control-Allow-Origin", { "https://app.example.com" })
    HTTP:set_header("Access-Control-Allow-Methods", { "GET, POST, OPTIONS" })
    HTTP:set_header("Access-Control-Allow-Headers", { "Content-Type, Authorization" })
  end
}""",
    ),
    _ex(
        "fw_permissions_policy", "fortiweb", "Headers", "Response headers",
        "Lock down browser features (Permissions-Policy)",
        "Disables camera, microphone and geolocation for the whole site via the "
        "Permissions-Policy header.",
        ["permissions-policy", "privacy", "security", "headers"],
        """-- Deny powerful browser features site-wide
when HTTP_RESPONSE {
  HTTP:set_header("Permissions-Policy",
    { "camera=(), microphone=(), geolocation=(), interest-cohort=()" })
}""",
    ),

    # ============================================================
    # FortiWeb — Headers / Request headers
    # ============================================================
    _ex(
        "fw_forward_real_ip", "fortiweb", "Headers", "Request headers",
        "Forward client IP to back-end",
        "Copies the real client IP into X-Real-IP for the pool member to consume.",
        ["client-ip", "x-real-ip", "upstream", "headers"],
        """-- Pass the true client IP upstream
when HTTP_REQUEST {
  HTTP:set_header("X-Real-IP", { tostring(IP:client_addr()) })
}""",
    ),
    _ex(
        "fw_pass_request_id", "fortiweb", "Headers", "Request headers",
        "Attach a request correlation ID",
        "If the client did not send X-Request-ID, stamp one from the client IP, "
        "its port and a counter so back-end logs can be correlated.",
        ["correlation-id", "tracing", "x-request-id", "headers"],
        """-- Ensure every request carries a correlation id
when RULE_INIT {
  count = 0
}
when HTTP_REQUEST {
  local rid = HTTP:header("X-Request-ID")
  if not rid or not rid[1] then
    count = count + 1
    HTTP:set_header("X-Request-ID",
      { tostring(IP:client_addr()) .. "-" .. tostring(TCP:client_port()) .. "-" .. count })
  end
}""",
    ),
    _ex(
        "fw_strip_inbound_forwarded", "fortiweb", "Headers", "Request headers",
        "Strip client-supplied forwarding headers",
        "Removes any inbound X-Forwarded-For / X-Real-IP the client tried to set, "
        "then re-adds a trusted value, defeating IP spoofing.",
        ["spoofing", "x-forwarded-for", "trust", "headers"],
        """-- Never trust forwarding headers from the client
when HTTP_REQUEST {
  HTTP:del_header("X-Real-IP")
  HTTP:set_header("X-Forwarded-For", { tostring(IP:client_addr()) })
}""",
    ),
    _ex(
        "fw_add_forwarded_proto", "fortiweb", "Headers", "Request headers",
        "Tell the back-end the request was HTTPS",
        "Sets X-Forwarded-Proto from the client connection so an app behind TLS offload builds correct "
        "absolute URLs.",
        ["x-forwarded-proto", "tls", "offload", "headers"],
        """-- Advertise the original scheme to the pool
when HTTP_REQUEST {
  HTTP:set_header("X-Forwarded-Proto", { HTTP:is_https() and "https" or "http" })
}""",
    ),

    # ============================================================
    # FortiWeb — Access control / Method & host
    # ============================================================
    _ex(
        "fw_block_methods", "fortiweb", "Access control", "Method & host",
        "Allow only safe HTTP methods",
        "Blocks any HTTP method outside a safe allow-list (stops TRACE, TRACK, "
        "DEBUG and friends).",
        ["methods", "allow-list", "trace", "access-control"],
        """-- Method allow-list
when HTTP_REQUEST {
  local ok = { GET = true, POST = true, HEAD = true, OPTIONS = true }
  local m = HTTP:method()
  if not ok[m] then
    debug("blocked method: %s\\n", m)
    HTTP:reply{status = 403, reason = "Forbidden", body = "Forbidden"}
  end
}""",
    ),
    _ex(
        "fw_block_host_mismatch", "fortiweb", "Access control", "Method & host",
        "Block unexpected Host header",
        "Rejects requests whose Host header is not one you serve — a cheap "
        "defence against host-header injection.",
        ["host-header", "injection", "vhost", "access-control"],
        """-- Only serve known hosts
when HTTP_REQUEST {
  local host = HTTP:host()
  if host ~= "www.example.com" and host ~= "example.com" then
    debug("bad host: %s\\n", tostring(host))
    HTTP:reply{status = 403, reason = "Forbidden", body = "Forbidden"}
  end
}""",
    ),

    # ============================================================
    # FortiWeb — Access control / Client filtering
    # ============================================================
    _ex(
        "fw_block_missing_ua", "fortiweb", "Access control", "Client filtering",
        "Block requests without a User-Agent",
        "A common bot/scanner tell: no User-Agent header. Block it.",
        ["user-agent", "bots", "scanner", "access-control"],
        """-- Block requests that carry no User-Agent
when HTTP_REQUEST {
  local ua = HTTP:header("User-Agent")
  if not ua or not ua[1] or ua[1] == "" then
    debug("blocked: empty User-Agent from %s\\n", tostring(IP:client_addr()))
    HTTP:reply{status = 403, reason = "Forbidden", body = "Forbidden"}
  end
}""",
    ),
    _ex(
        "fw_block_bad_ua", "fortiweb", "Access control", "Client filtering",
        "Block known scanner User-Agents",
        "Blocks requests whose User-Agent matches common attack-tool signatures "
        "(sqlmap, nikto, nmap, masscan).",
        ["user-agent", "sqlmap", "nikto", "access-control"],
        """-- Drop obvious scanner tools by User-Agent
when HTTP_REQUEST {
  local h = HTTP:header("User-Agent")
  local ua = (h and h[1] or ""):lower()
  local bad = { "sqlmap", "nikto", "nmap", "masscan", "acunetix" }
  for _, sig in ipairs(bad) do
    if ua:find(sig, 1, true) then
      debug("blocked scanner UA: %s\\n", sig)
      return HTTP:reply{status = 403, reason = "Forbidden", body = "Forbidden"}
    end
  end
}""",
    ),
    _ex(
        "fw_block_admin_path", "fortiweb", "Access control", "Client filtering",
        "Restrict /admin to one IP",
        "Blocks access to a sensitive path unless the client IP matches an "
        "allow-list.",
        ["admin", "ip-allowlist", "access-control", "client-ip"],
        """-- Only one office IP may reach /admin
when HTTP_REQUEST {
  local addr = tostring(IP:client_addr())
  if HTTP:path():find("^/admin") and addr ~= "203.0.113.10" then
    debug("admin blocked for %s\\n", addr)
    HTTP:reply{status = 403, reason = "Forbidden", body = "Forbidden"}
  end
}""",
    ),
    _ex(
        "fw_require_api_key", "fortiweb", "Access control", "Client filtering",
        "Require an API key header on /api",
        "Blocks API requests that arrive without an X-API-Key header (a coarse "
        "gate in front of the app's own auth).",
        ["api-key", "auth", "api", "access-control"],
        """-- Reject /api calls lacking an API key
when HTTP_REQUEST {
  local key = HTTP:header("X-API-Key")
  if HTTP:path():find("^/api/") and (not key or not key[1] or key[1] == "") then
    debug("api call without key from %s\\n", tostring(IP:client_addr()))
    HTTP:reply{status = 403, reason = "Forbidden", body = "Forbidden"}
  end
}""",
    ),

    # ============================================================
    # FortiWeb — Redirects & rewrites / Redirects
    # ============================================================
    _ex(
        "fw_redirect_legacy_path", "fortiweb", "Redirects & rewrites", "Redirects",
        "Redirect a legacy path to a new host",
        "Redirects an old path prefix to a new location, preserving the tail of "
        "the path.",
        ["redirect", "migration", "legacy", "301"],
        """-- Send /old/* to the new site
when HTTP_REQUEST {
  -- HTTP:url() arrives decoded: encode it again, or a %0d%0a in it adds headers to the answer
  local function enc(u)
    return (u:gsub("[^%w%-%._~/%?&=]", function(ch) return string.format("%%%02X", ch:byte()) end))
  end
  local url = HTTP:url()
  if url:find("^/old/") then
    HTTP:redirect("https://new.example.com%s", enc((url:gsub("^/old/", "/"))))
  end
}""",
    ),
    _ex(
        "fw_force_www", "fortiweb", "Redirects & rewrites", "Redirects",
        "Redirect apex to www",
        "Sends bare-domain traffic to the canonical www host over HTTPS, "
        "preserving the path.",
        ["redirect", "www", "canonical", "apex"],
        """-- example.com -> www.example.com
when HTTP_REQUEST {
  -- HTTP:url() arrives decoded: encode it again, or a %0d%0a in it adds headers to the answer
  local function enc(u)
    return (u:gsub("[^%w%-%._~/%?&=]", function(ch) return string.format("%%%02X", ch:byte()) end))
  end
  if HTTP:host() == "example.com" then
    HTTP:redirect("https://www.example.com%s", enc(HTTP:url()))
  end
}""",
    ),
    _ex(
        "fw_maintenance_mode", "fortiweb", "Redirects & rewrites", "Redirects",
        "Maintenance mode with an IP bypass",
        "Redirects everyone to a maintenance page, except operators coming from "
        "an allow-listed IP who still reach the site.",
        ["maintenance", "redirect", "bypass", "client-ip"],
        """-- Send all visitors to a status page during maintenance
when HTTP_REQUEST {
  if tostring(IP:client_addr()) ~= "203.0.113.10" and not HTTP:path():find("^/maintenance") then
    HTTP:redirect("https://status.example.com/maintenance")
  end
}""",
    ),

    # ============================================================
    # FortiWeb — Redirects & rewrites / Rewrites
    # ============================================================
    _ex(
        "fw_rewrite_api_prefix", "fortiweb", "Redirects & rewrites", "Rewrites",
        "Rewrite /api/v1 to /v1 upstream",
        "Strips a public path prefix before the request reaches the pool.",
        ["rewrite", "api", "prefix", "url"],
        """-- Public /api/v1/... -> upstream /v1/...
when HTTP_REQUEST {
  local path = HTTP:path()
  if path:find("^/api/v1/") then
    HTTP:set_path((path:gsub("^/api/v1/", "/v1/")))
  end
}""",
    ),
    _ex(
        "fw_strip_index", "fortiweb", "Redirects & rewrites", "Rewrites",
        "Rewrite /index.html to /",
        "Normalises directory-index URLs to their clean form before they hit the "
        "back-end.",
        ["rewrite", "index", "normalise", "url"],
        """-- Drop a trailing index.html from the path
when HTTP_REQUEST {
  local path = HTTP:path()
  if path:find("/index%.html$") then
    HTTP:set_path((path:gsub("/index%.html$", "/")))
  end
}""",
    ),

    # ============================================================
    # FortiWeb — Client IP & geo
    # ============================================================
    _ex(
        "fw_block_ip", "fortiweb", "Client IP & geo", "",
        "Block a bad client IP or prefix",
        "Drops traffic from a specific abusive IP or an entire /24 style prefix "
        "matched on the address string.",
        ["client-ip", "blocklist", "abuse", "access-control"],
        """-- Deny a known-bad address / prefix
when HTTP_REQUEST {
  local addr = tostring(IP:client_addr())
  if addr == "198.51.100.7" or addr:find("^192%.0%.2%.") then
    debug("blocked bad ip: %s\\n", addr)
    HTTP:reply{status = 403, reason = "Forbidden", body = "Forbidden"}
  end
}""",
    ),
    _ex(
        "fw_tag_internal_ip", "fortiweb", "Client IP & geo", "",
        "Tag internal vs external clients",
        "Stamps an X-Client-Zone request header so the app can tell RFC1918 "
        "internal clients from the public internet.",
        ["client-ip", "rfc1918", "zone", "headers"],
        """-- Label the client's network zone for the back-end
when HTTP_REQUEST {
  local addr = tostring(IP:client_addr())
  local zone = "external"
  if addr:find("^10%.") or addr:find("^192%.168%.") then
    zone = "internal"
  end
  HTTP:set_header("X-Client-Zone", { zone })
}""",
    ),

    # ============================================================
    # FortiWeb — Request body & content
    # ============================================================
    _ex(
        "fw_block_sqli_body", "fortiweb", "Request body & content", "",
        "Block SQLi keywords in the request body",
        "A cheap heuristic: inspect the POST body and stop obvious SQL-injection "
        "payloads before they reach the app. 8.0 answers 403; 7.6 cannot answer "
        "once the body arrived, so there the app receives an empty body.",
        ["sqli", "body", "waf", "heuristic"],
        """-- Heuristic SQLi check on the request body
when HTTP_REQUEST {
  HTTP:collect()
}
when HTTP_DATA_REQUEST {
  local low = (HTTP:body() or ""):lower()
  if low:find("union select", 1, true) or low:find("' or '1'='1", 1, true) then
    debug("sqli heuristic tripped in body\\n")
    HTTP:set_body("")  -- 7.6 cannot answer at this stage: the app gets an empty body
    HTTP:reply{status = 403, reason = "Forbidden", body = "Forbidden"}
  end
}""",
    ),
    _ex(
        "fw_require_json_api", "fortiweb", "Request body & content", "",
        "Require JSON content-type on API writes",
        "Blocks POST/PUT requests to /api that are not declared as "
        "application/json.",
        ["content-type", "json", "api", "access-control"],
        """-- Enforce application/json on API writes
when HTTP_REQUEST {
  local m = HTTP:method()
  if HTTP:path():find("^/api/") and (m == "POST" or m == "PUT") then
    local h = HTTP:header("Content-Type")
    local ct = (h and h[1] or ""):lower()
    if not ct:find("application/json", 1, true) then
      debug("non-json api write rejected: %s\\n", ct)
      HTTP:reply{status = 403, reason = "Forbidden", body = "Forbidden"}
    end
  end
}""",
    ),
    _ex(
        "fw_block_upload_ext", "fortiweb", "Request body & content", "",
        "Block dangerous upload extensions",
        "Rejects requests whose URL targets an executable/script extension often "
        "used for web-shell uploads.",
        ["upload", "webshell", "extension", "access-control"],
        """-- Deny risky file extensions in the path
when HTTP_REQUEST {
  local path = HTTP:path():lower()
  local bad = { "%.php$", "%.jsp$", "%.asp$", "%.aspx$", "%.sh$", "%.exe$" }
  for _, pat in ipairs(bad) do
    if path:find(pat) then
      debug("blocked risky extension: %s\\n", path)
      return HTTP:reply{status = 403, reason = "Forbidden", body = "Forbidden"}
    end
  end
}""",
    ),

    # ============================================================
    # FortiWeb — Logging & debug
    # ============================================================
    _ex(
        "fw_audit_payment", "fortiweb", "Logging & debug", "",
        "Mark payment paths",
        "Marks requests to checkout/payment paths with a header the back-end can "
        "log, and writes a debug line (seen only with a debug flow running).",
        ["audit", "payment", "logging", "compliance"],
        """-- Mark and trace payment traffic
when HTTP_REQUEST {
  local path = HTTP:path()
  if path:find("^/checkout") or path:find("^/pay") then
    debug("payment path hit: %s from %s\\n", path, tostring(IP:client_addr()))
    HTTP:set_header("X-Audit", { "payment" })
  end
}""",
    ),
    _ex(
        "fw_debug_request", "fortiweb", "Logging & debug", "",
        "Log method, URL and User-Agent",
        "A verbose debug line for troubleshooting a policy — the request line and "
        "client for every hit (seen only with a debug flow running).",
        ["debug", "logging", "troubleshoot", "verbose"],
        """-- One debug line per request
when HTTP_REQUEST {
  local ua = HTTP:header("User-Agent")
  debug("%s %s ua=%s ip=%s\\n", HTTP:method(), HTTP:url(),
    ua and ua[1] or "-", tostring(IP:client_addr()))
}""",
    ),
    _ex(
        "fw_log_suspicious_path", "fortiweb", "Logging & debug", "",
        "Log probes for common secret files",
        "Writes a debug line (without blocking) for well-known sensitive paths so "
        "you can watch recon activity before deciding to block.",
        ["recon", "logging", "dotfiles", "monitoring"],
        """-- Watch for recon against sensitive paths
when HTTP_REQUEST {
  local path = HTTP:path():lower()
  if path:find("/%.git") or path:find("/%.env")
     or path:find("/wp%-login") or path:find("/phpmyadmin") then
    debug("recon probe: %s from %s\\n", path, tostring(IP:client_addr()))
  end
}""",
    ),

    # ============================================================
    # FortiWeb — Rate/abuse heuristics
    # ============================================================
    _ex(
        "fw_block_long_query", "fortiweb", "Rate/abuse heuristics", "",
        "Block absurdly long query strings",
        "Rejects requests whose URL is longer than a sane limit — a blunt guard "
        "against buffer-stuffing and injection payloads.",
        ["query-string", "length", "dos", "heuristic"],
        """-- Cap the URL length
when HTTP_REQUEST {
  local url = HTTP:url()
  if #url > 2048 then
    debug("blocked oversized URL len=%d\\n", #url)
    HTTP:reply{status = 403, reason = "Forbidden", body = "Forbidden"}
  end
}""",
    ),
    _ex(
        "fw_block_post_no_referer", "fortiweb", "Rate/abuse heuristics", "",
        "Block cross-site POSTs missing a Referer",
        "A lightweight CSRF heuristic: state-changing POSTs to the app should "
        "carry a same-site Referer; block those that do not.",
        ["csrf", "referer", "post", "heuristic"],
        """-- Require a same-site Referer on POSTs
when HTTP_REQUEST {
  if HTTP:method() == "POST" then
    local h = HTTP:header("Referer")
    local ref = h and h[1] or ""
    if not ref:find("^https://www%.example%.com/") then
      debug("csrf heuristic: bad referer %s\\n", ref)
      HTTP:reply{status = 403, reason = "Forbidden", body = "Forbidden"}
    end
  end
}""",
    ),

    # ============================================================
    # FortiADC — Headers / Response headers
    # ============================================================
    _ex(
        "adc_add_headers", "fortiadc", "Headers", "Response headers",
        "Add security response headers",
        "FortiADC HTTP_RESPONSE block that injects hardening headers on the way "
        "out.",
        ["hsts", "nosniff", "security", "headers"],
        """when HTTP_RESPONSE {
  HTTP:header_remove("X-Content-Type-Options")
  HTTP:header_insert("X-Content-Type-Options", "nosniff")
  HTTP:header_remove("Strict-Transport-Security")
  HTTP:header_insert("Strict-Transport-Security", "max-age=31536000")
  HTTP:header_remove("X-Frame-Options")
  HTTP:header_insert("X-Frame-Options", "SAMEORIGIN")
}""",
    ),
    _ex(
        "adc_strip_fingerprint", "fortiadc", "Headers", "Response headers",
        "Strip Server / X-Powered-By",
        "FortiADC HTTP_RESPONSE block that removes fingerprinting headers on the "
        "way out.",
        ["fingerprint", "server", "security", "headers"],
        """when HTTP_RESPONSE {
  HTTP:header_remove("Server")
  HTTP:header_remove("X-Powered-By")
}""",
    ),
    _ex(
        "adc_cors", "fortiadc", "Headers", "Response headers",
        "Add CORS headers on responses",
        "Emits Access-Control-* headers so a single-page app on another origin "
        "can call this virtual server.",
        ["cors", "access-control", "spa", "headers"],
        """when HTTP_RESPONSE {
  HTTP:header_remove("Access-Control-Allow-Origin")
  HTTP:header_insert("Access-Control-Allow-Origin", "https://app.example.com")
  HTTP:header_remove("Access-Control-Allow-Methods")
  HTTP:header_insert("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
  HTTP:header_remove("Access-Control-Allow-Headers")
  HTTP:header_insert("Access-Control-Allow-Headers", "Content-Type, Authorization")
}""",
    ),

    # ============================================================
    # FortiADC — Headers / Request headers
    # ============================================================
    _ex(
        "adc_forward_ip", "fortiadc", "Headers", "Request headers",
        "Insert X-Forwarded-For",
        "Adds the client IP as X-Forwarded-For on the request.",
        ["client-ip", "x-forwarded-for", "upstream", "headers"],
        """when HTTP_REQUEST {
  local ip = IP:client_addr()
  if ip ~= nil then
    HTTP:header_remove("X-Forwarded-For")
    HTTP:header_insert("X-Forwarded-For", ip)
  end
}""",
    ),
    _ex(
        "adc_forwarded_proto", "fortiadc", "Headers", "Request headers",
        "Set X-Forwarded-Proto to https",
        "Tells a back-end behind TLS offload that the client connection was "
        "encrypted, so it builds correct absolute URLs.",
        ["x-forwarded-proto", "tls", "offload", "headers"],
        """when HTTP_REQUEST {
  HTTP:header_remove("X-Forwarded-Proto")
  HTTP:header_insert("X-Forwarded-Proto", "https")
}""",
    ),

    # ============================================================
    # FortiADC — URI rewrites
    # ============================================================
    _ex(
        "adc_rewrite_api_prefix", "fortiadc", "URI rewrites", "",
        "Rewrite /api/v1 to /v1",
        "Strips a public API prefix from the URI before it reaches the pool.",
        ["rewrite", "uri", "api", "prefix"],
        """when HTTP_REQUEST {
  local uri = HTTP:uri_get()
  if string.find(uri, "^/api/v1/") then
    HTTP:uri_set((string.gsub(uri, "^/api/v1/", "/v1/")))
  end
}""",
    ),
    _ex(
        "adc_rewrite_legacy", "fortiadc", "URI rewrites", "",
        "Rewrite a legacy URI prefix",
        "Silently maps an old path prefix onto its replacement without a visible "
        "redirect.",
        ["rewrite", "uri", "legacy", "migration"],
        """when HTTP_REQUEST {
  local uri = HTTP:uri_get()
  if string.find(uri, "^/legacy/") then
    HTTP:uri_set((string.gsub(uri, "^/legacy/", "/app/")))
  end
}""",
    ),

    # ============================================================
    # FortiADC — Redirects
    # ============================================================
    _ex(
        "adc_redirect_www", "fortiadc", "Redirects", "",
        "Redirect apex to www",
        "Sends bare-domain requests to the www host, preserving the URI.",
        ["redirect", "www", "canonical", "apex"],
        """when HTTP_REQUEST {
  local host = HTTP:header_get_value("Host")
  if host == "example.com" then
    HTTP:redirect("https://www.example.com%s", HTTP:uri_get())
  end
}""",
    ),
    _ex(
        "adc_redirect_legacy", "fortiadc", "Redirects", "",
        "Redirect a retired path",
        "Issues a visible redirect from a retired path to its new canonical "
        "location.",
        ["redirect", "legacy", "migration", "301"],
        """when HTTP_REQUEST {
  local uri = HTTP:uri_get()
  if string.find(uri, "^/promo2019") then
    HTTP:redirect("https://www.example.com/offers")
  end
}""",
    ),

    # ============================================================
    # FortiADC — Access control
    # ============================================================
    _ex(
        "adc_block_ua", "fortiadc", "Access control", "",
        "Close connection for scanner User-Agent",
        "Drops requests whose User-Agent matches a scanner signature.",
        ["user-agent", "sqlmap", "scanner", "access-control"],
        """when HTTP_REQUEST {
  local ua = HTTP:header_get_value("User-Agent")
  if ua ~= nil and string.find(string.lower(ua), "sqlmap", 1, true) then
    debug("dropping scanner: " .. ua)
    HTTP:close()
  end
}""",
    ),
    _ex(
        "adc_block_dot_git", "fortiadc", "Access control", "",
        "Close connection on /.git or /.env",
        "Drops probes for exposed VCS/secret files before they reach a pool.",
        ["dotfiles", "git", "env", "access-control"],
        """when HTTP_REQUEST {
  local uri = HTTP:uri_get()
  if string.find(uri, "/%.git") or string.find(uri, "/%.env") then
    debug("blocked secret-file probe: " .. uri)
    HTTP:close()
  end
}""",
    ),
    _ex(
        "adc_block_admin_ip", "fortiadc", "Access control", "",
        "Restrict /admin by client IP",
        "Closes the connection to /admin unless the client IP is on the "
        "allow-list.",
        ["admin", "client-ip", "allowlist", "access-control"],
        """when HTTP_REQUEST {
  local uri = HTTP:uri_get()
  local ip  = IP:client_addr()
  if string.find(uri, "^/admin") and ip ~= "203.0.113.10" then
    debug("admin blocked for " .. tostring(ip))
    HTTP:close()
  end
}""",
    ),
    _ex(
        "adc_block_missing_host", "fortiadc", "Access control", "",
        "Close connection when Host is absent",
        "HTTP/1.1 requests must carry a Host header; drop the ones that do not.",
        ["host-header", "http11", "malformed", "access-control"],
        """when HTTP_REQUEST {
  local host = HTTP:header_get_value("Host")
  if host == nil or host == "" then
    debug("dropped request with no Host header")
    HTTP:close()
  end
}""",
    ),

    # ============================================================
    # FortiADC — Load-balance routing
    # ============================================================
    _ex(
        "adc_route_by_path", "fortiadc", "Load-balance routing", "",
        "Route /api to a dedicated pool",
        "Sends API traffic to a specific back-end pool, everything else to the "
        "default.",
        ["routing", "pool", "api", "load-balance"],
        """when HTTP_REQUEST {
  local uri = HTTP:uri_get()
  if string.find(uri, "^/api/") then
    LB:routing("cr-api")
  else
    LB:routing("cr-web")
  end
}""",
    ),
    _ex(
        "adc_route_by_header", "fortiadc", "Load-balance routing", "",
        "Canary routing by header",
        "Routes a small canary cohort (by a header flag) to a separate pool for "
        "progressive rollout.",
        ["canary", "routing", "pool", "rollout"],
        """when HTTP_REQUEST {
  local flag = HTTP:header_get_value("X-Canary")
  if flag == "1" then
    LB:routing("cr-canary")
  else
    LB:routing("cr-stable")
  end
}""",
    ),
    _ex(
        "adc_route_by_host", "fortiadc", "Load-balance routing", "",
        "Route by Host header",
        "Sends each virtual host to its own back-end pool on a shared listener.",
        ["routing", "vhost", "pool", "host-header"],
        """when HTTP_REQUEST {
  local host = HTTP:header_get_value("Host")
  if host == "shop.example.com" then
    LB:routing("cr-shop")
  elseif host == "api.example.com" then
    LB:routing("cr-api")
  else
    LB:routing("cr-web")
  end
}""",
    ),
    _ex(
        "adc_route_by_ua", "fortiadc", "Load-balance routing", "",
        "Route mobile clients to a mobile pool",
        "Inspects the User-Agent and directs mobile browsers to a pool tuned for "
        "the mobile site.",
        ["routing", "mobile", "user-agent", "pool"],
        """when HTTP_REQUEST {
  local ua = HTTP:header_get_value("User-Agent")
  if ua ~= nil and string.find(string.lower(ua), "mobile", 1, true) then
    LB:routing("cr-mobile")
  else
    LB:routing("cr-desktop")
  end
}""",
    ),
    _ex(
        "adc_routing_policy", "fortiadc", "Load-balance routing", "",
        "Select a named routing policy",
        "Hands the request to a content routing of the virtual server by name "
        "(LB:routing takes content routing names, never pool names).",
        ["routing-policy", "content-routing", "load-balance", "policy"],
        """when HTTP_REQUEST {
  local uri = HTTP:uri_get()
  if string.find(uri, "^/video/") then
    LB:routing("cr-media")
  else
    LB:routing("cr-default")
  end
}""",
    ),

    # ============================================================
    # FortiADC — Logging
    # ============================================================
    _ex(
        "adc_debug_request", "fortiadc", "Logging", "",
        "Debug-log the request line",
        "Emits a debug entry with the URI and client IP for every request — "
        "handy while building a policy.",
        ["debug", "logging", "troubleshoot", "uri"],
        """when HTTP_REQUEST {
  local uri = HTTP:uri_get()
  local ip  = IP:client_addr()
  debug("req " .. tostring(uri) .. " from " .. tostring(ip))
}""",
    ),

]


def categories(target: str | None = None) -> list[str]:
    seen: list[str] = []
    for ex in _EXAMPLES:
        if target and ex["target"] != target:
            continue
        if ex["category"] not in seen:
            seen.append(ex["category"])
    return seen


def groups(target: str | None = None) -> list[str]:
    """Alias of categories() using the newer ``group`` key."""
    return categories(target)


def for_target(target: str) -> list[dict[str, Any]]:
    return [e for e in _EXAMPLES if e["target"] == target]


def all_examples() -> list[dict[str, Any]]:
    return _EXAMPLES


def get(example_id: str) -> dict[str, Any] | None:
    for ex in _EXAMPLES:
        if ex["id"] == example_id:
            return ex
    return None
