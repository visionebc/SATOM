"""Sign-in of a Scout provider or agent whose gateway token expires.

Some OpenAI-compatible gateways take no fixed API key: a technical user signs
in (or a client authenticates with client credentials) and gets a token that
lives a limited time. A provider (Settings > AI > Providers) or an agent
(Settings > AI > Agents) therefore carries an *authentication* of its own,
configured on the same form -- the shape VEYRS uses:

* ``api_key`` (default) -- the stored key is sent as ``Authorization: Bearer``.
* ``session`` -- POST user name and password to a token URL, read the token
  from the answer.
* ``oauth2`` -- OAuth 2.0 client credentials grant (RFC 6749 section 4.4).
* ``connection`` -- borrow the token of a Plugin Studio HTTP connection (how
  4.15.0 did it; kept so those setups keep working).

The token is obtained and renewed by the same engine as a Plugin Studio
connection (``studio_http.bearer_token``): renewed BEFORE it expires, with the
lifetime worked out by itself when nobody knows it (``expires_in`` /
``expires_at`` in the answer, the JWT's ``exp``, else 240 s for a session,
300 s for OAuth2). A lifetime typed on the form is a CEILING: the server's
shorter one wins. A 401 from the gateway means one new sign-in and one retry
(the callers' business: ``advisor.provider_send`` / ``scout_agents._send``).

The password, client secret and token are never logged nor returned.
"""
from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import urlsplit, urlunsplit

from . import studio_http as H
from .advisor_providers import ProviderError

MODES = ("api_key", "session", "oauth2", "connection")
TOKEN_MODES = ("session", "oauth2")
#: Provider kinds that take a bearer token from a sign-in (OpenAI chat API).
KINDS = ("openai",)

SESSION_KEYS = ("token_url", "username", "username_field", "password_field",
                "body_format", "token_field", "lifetime_minutes")
OAUTH_KEYS = ("token_url", "client_id", "scope", "token_field", "lifetime_minutes")
CONFIG_KEYS = frozenset(SESSION_KEYS + OAUTH_KEYS)
#: Same bounds as a Plugin Studio connection: 1 minute to 7 days.
LIFETIME_MAX_MIN = H.TOKEN_TTL_MAX_S // 60

_FIELD = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_PATH = re.compile(r"^[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,5}$")

#: Token cache of every provider/agent sign-in (per worker process).
_TOKENS: dict = {}
#: Test seam: an ``httpx.MockTransport`` (None = the real, guarded network).
_transport = None


def mode_of(row: dict | None) -> str:
    """The authentication of a stored provider/agent row. Rows saved before
    this existed have no ``auth``: a connection, or the API key."""
    row = row or {}
    mode = row.get("auth") or ""
    if mode == "connection" or mode not in MODES:
        # A connection without a slug borrows nothing: it is the key.
        return "connection" if row.get("connection") else "api_key"
    return mode


def clean(mode: str, config: dict | None, *, kind: str, has_secret: bool) -> dict:
    """A cleaned copy of *config* for *mode*, or ``ValueError`` saying what is
    wrong. Keys of the other mode are dropped (the form sends them all)."""
    if mode not in MODES:
        raise ValueError("authentication must be one of %s" % ", ".join(MODES))
    if mode not in TOKEN_MODES:
        return {}
    if kind not in KINDS:
        raise ValueError("signing in with a user or an OAuth 2.0 client is for an "
                         "OpenAI-compatible endpoint only")
    config = config if isinstance(config, dict) else {}
    unknown = set(config) - CONFIG_KEYS
    if unknown:
        raise ValueError("unknown sign-in settings: %s" % ", ".join(sorted(unknown)))
    keys = SESSION_KEYS if mode == "session" else OAUTH_KEYS
    out = {}
    for k in keys:
        v = config.get(k)
        if v is None:
            continue
        v = v.strip() if isinstance(v, str) else v
        if v == "":
            continue
        out[k] = v
    url = str(out.get("token_url") or "")
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        raise ValueError("the token URL must be an http(s) URL without credentials in it")
    if p.fragment:
        raise ValueError("the token URL cannot carry a #fragment")
    if not has_secret:
        raise ValueError("the %s is required" % ("password" if mode == "session" else "client secret"))
    if mode == "session":
        if not out.get("username"):
            raise ValueError("the user name is required")
        for k, label in (("username_field", "user field"), ("password_field", "password field")):
            if k in out and not _FIELD.match(str(out[k])):
                raise ValueError("the %s takes letters, digits, _ . : - only" % label)
        if out.get("body_format", "auto") not in ("auto", "json", "form"):
            raise ValueError("the body is JSON, Form or Auto")
        if out.get("body_format") == "auto":
            out.pop("body_format")
    if mode == "oauth2" and not out.get("client_id"):
        raise ValueError("the client ID is required")
    if "token_field" in out and not _PATH.match(str(out["token_field"])):
        raise ValueError("the token field is a name or a dotted path (data.access_token)")
    if "lifetime_minutes" in out:
        try:
            minutes = int(str(out["lifetime_minutes"]))
        except ValueError:
            raise ValueError("the session lifetime is a whole number of minutes, "
                             "or empty for Auto") from None
        if not 1 <= minutes <= LIFETIME_MAX_MIN:
            raise ValueError("the session lifetime is 1 to %d minutes, or empty for Auto"
                             % LIFETIME_MAX_MIN)
        out["lifetime_minutes"] = minutes
    for k, v in out.items():
        if isinstance(v, str) and (len(v) > 2048 or H._CTRL.search(v)):  # noqa: SLF001
            raise ValueError("%s is too long or has control characters" % k.replace("_", " "))
    return out


def _cache_prefix(owner: str) -> str:
    return "ai:%s:" % owner


def definition(owner: str, mode: str, config: dict) -> dict:
    """The sign-in as ``studio_http`` reads a connection. The cache slot is
    tied to the configuration, so an edited form never reuses a token the
    old one obtained."""
    digest = hashlib.sha256(json.dumps([mode, config], sort_keys=True).encode()).hexdigest()[:16]
    d = {"slug": _cache_prefix(owner) + digest, "auth": mode, "timeout": 20,
         "typed_where": "the form",
         "token_ttl": int(config.get("lifetime_minutes") or 0) * 60,
         "token_field": config.get("token_field") or ""}
    if mode == "session":
        p = urlsplit(config["token_url"])
        d.update(base_url=urlunsplit((p.scheme, p.netloc, "", "", "")),
                 token_url=(p.path or "/") + ("?" + p.query if p.query else ""),
                 username=config.get("username") or "",
                 username_field=config.get("username_field") or "",
                 password_field=config.get("password_field") or "",
                 body_format=config.get("body_format") or "")
    else:
        d.update(token_url=config["token_url"], client_id=config.get("client_id") or "",
                 scope=config.get("scope") or "")
    return d


def _verify():
    from . import trust_store
    return trust_store.verify_param()


def bearer(owner: str, row: dict, secret: str, *, fresh: bool = False, what: str = "provider") -> str:
    """The current token of a ``session``/``oauth2`` row, signing in when the
    cached one is missing or due; ``fresh`` signs in again first (the
    gateway just answered 401). Raises :class:`ProviderError`."""
    mode = mode_of(row)
    if mode not in TOKEN_MODES:
        raise ProviderError("this %s does not sign in" % what)
    if not secret:
        raise ProviderError("no %s is stored for this %s: edit it and type it again"
                            % ("password" if mode == "session" else "client secret", what))
    d = definition(owner, mode, row.get("auth_config") or {})
    try:
        return H.bearer_token(d, secret, verify=_verify(), transport=_transport,
                              tokens=_TOKENS, fresh=fresh)
    except H.ConnectionError_ as exc:
        raise ProviderError("sign-in failed: %s" % exc) from None


def test(owner: str, row: dict, secret: str, *, what: str = "provider") -> dict:
    """Sign in now (never from the cache) and say how long the token is kept:
    ``{"lifetime": "..."}``. Raises :class:`ProviderError`."""
    bearer(owner, row, secret, fresh=True, what=what)
    return {"lifetime": lifetime_note(owner, row)}


def lifetime_note(owner: str, row: dict) -> str:
    """What the last sign-in of *row* learnt about the token's lifetime
    ("3600 s (from the answer's expires_in)"), or "" before any sign-in."""
    mode = mode_of(row)
    if mode not in TOKEN_MODES:
        return ""
    d = definition(owner, mode, row.get("auth_config") or {})
    return H.lifetime_note(_TOKENS, d["slug"])


def forget(owner: str) -> None:
    """Drop every cached token of *owner* (saved again, or deleted)."""
    prefix = _cache_prefix(owner)
    with H._LOCK:  # noqa: SLF001
        for k in [k for k in _TOKENS if k.startswith(prefix)]:
            _TOKENS.pop(k, None)
