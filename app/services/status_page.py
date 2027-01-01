"""The state of the backends on a page of an outside Linux server.

SATOM is not reachable for everybody, the state of the backends may have to be.
One Linux server asks ``GET /api/v1/backends/status`` every minute and shows the
answer behind its own sign-in, against a group of the directory (Active
Directory or LDAP). Nobody on that page talks to SATOM.

* what it shows, and which address may ask: Settings > System > API Gateway
  (:mod:`api_gateway`, keys ``status_scope`` and ``status_servers``);
* :func:`document`: the answer;
* :func:`installer`: the script that sets the page up on the server
  (``app/kits/status_page.sh``), and :func:`environment`: its values.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta
from pathlib import Path

from ..extensions import db
from ..models_api_token import ApiToken, mint_token
from . import api_gateway as gw
from . import service_owners as so
from . import service_status as SS

CAPABILITY = "backend_status"
#: How long one answer may ask devices before the rest shows its last answer.
BUDGET_S = 20.0
TOKEN_DAYS = 365
STATES = ("ok", "warn", "bad", "unknown")
KIT = Path(__file__).resolve().parents[1] / "kits" / "status_page.sh"


class StatusPageError(ValueError):
    """Why the page cannot be set up, in words."""


# -- the answer ---------------------------------------------------------------- #
def services(scope: str) -> list:
    """What the page shows: nothing, all, or the services of one SATOM group."""
    if scope == "all":
        return [so.Service(ap, n) for ap in so.devices()
                for n in sorted(so.names_on(ap), key=str.lower)]
    if scope.startswith("group:"):
        seen = {a.id for a in so.devices()}
        return [s for s in so.group_services(int(scope[6:])) if s.appliance.id in seen]
    return []


def _iso(when) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ") if when else ""


def document() -> dict:
    listed = services(gw.current().get("status_scope") or "")
    answers = {s.key: SS.answer(s) for s in listed}
    # shortcut: one device after another inside one request; ask in parallel, or
    # from the scheduler, when BUDGET_S no longer gets round all in a few minutes.
    stale = datetime.utcnow() - timedelta(seconds=SS.FRESH_S)
    waiting = sorted((s for s in listed if (answers[s.key]["at"] or datetime.min) < stale),
                     key=lambda s: answers[s.key]["at"] or datetime.min)
    end = time.monotonic() + BUDGET_S
    for s in waiting:
        if time.monotonic() > end:
            break
        answers[s.key] = SS.answer(s, refresh=True)
    copies, out = SS.cached_many(listed), []
    for s in listed:
        ans = answers[s.key]
        said = SS.verdict(s, ans, SS.certificates(s, copies.get(s.key, {})))
        servers = [{"address": m["address"], "pool": m["pool"],
                    "state": "out" if m["status"] != "enable" else m["health"]}
                   for m in ans.get("members") or []]
        out.append({
            "service": s.name, "device": s.appliance.name, "state": said["light"],
            "text": said["text"], "servers": servers, "servers_total": len(servers),
            "servers_up": sum(m["state"] == "up" for m in servers),     # seen up, not supposed
            "checked_at": _iso(ans.get("at"))})
    return {"generated_at": _iso(datetime.utcnow()), "services": out,
            "summary": {k: sum(r["state"] == k for r in out) for k in STATES}}


# -- the Linux server ---------------------------------------------------------- #
def installer() -> str:
    """The script, without any value in it."""
    return KIT.read_text(encoding="utf-8")


_LINE = re.compile(r"[^\x00-\x1f\x7f]*\Z")
_HOST = re.compile(r"[A-Za-z0-9.-]{1,253}(:\d{1,5})?\Z")
_USER = re.compile(r"[A-Za-z0-9._@-]{1,64}\Z")


def environment(form) -> dict:
    """The installer's values from the form, checked. The token and the
    password of the directory travel in the environment of that one run."""
    def text(key):
        v = str(form.get(key) or "").strip()
        if not _LINE.match(v) or len(v) > 1000:
            raise StatusPageError("%s: one line of text, please." % key)
        return v
    url = text("satom_url").rstrip("/")
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d{1,5})?", url):
        raise StatusPageError("Address of SATOM: https:// and the name, for example "
                              "https://satom.example.com.")
    hosts = text("ldap_hosts").split()
    if not hosts or not all(_HOST.match(h) for h in hosts):
        raise StatusPageError("Domain controllers: names or addresses, separated by spaces.")
    port = text("port") or "8443"
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise StatusPageError("Port: a number from 1 to 65535.")
    need = {"ldap_base": "Search base", "ldap_bind_dn": "Account that searches",
            "ldap_group": "Group that may enter"}
    got = {k: text(k) for k in need}
    for k, label in need.items():
        if "=" not in got[k] or any(c in got[k] for c in '"\\?'):
            raise StatusPageError("%s: its full name in the directory, for example "
                                  "CN=Status,OU=Groups,DC=example,DC=com." % label)
    users = re.split(r"[\s,;]+", str(form.get("ldap_users") or "").strip())
    users = [u for u in users if u]
    if not all(_USER.match(u) for u in users):
        raise StatusPageError("Only these users: account names, separated by commas.")
    ca = str(form.get("ca_pem") or "").replace("\r\n", "\n").strip()
    if ca and not re.fullmatch(r"(-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+"
                               r"-----END CERTIFICATE-----\n*)+", ca + "\n"):
        raise StatusPageError("Certificates of your CA: only the PEM blocks, from BEGIN "
                              "CERTIFICATE to END CERTIFICATE.")
    env = {"SATOM_URL": url, "PORT": port, "LDAP_HOSTS": " ".join(hosts),
           "LDAP_BASE": got["ldap_base"], "LDAP_BIND_DN": got["ldap_bind_dn"],
           "LDAP_GROUP": got["ldap_group"], "LDAP_USERS": " ".join(users),
           "LDAP_ATTR": "uid" if form.get("ldap_kind") == "ldap" else "sAMAccountName",
           "LDAP_TLS": "starttls" if form.get("ldap_tls") == "starttls" else "ldaps",
           "LDAP_PASSWORD": str(form.get("ldap_password") or "")}
    if not _LINE.match(env["LDAP_PASSWORD"]):
        raise StatusPageError("Password of that account: one line of text, please.")
    # An environment value holds 4000 characters: a chain goes in pieces.
    for i in range(0, len(ca), 3900):
        env["CA_PEM_%d" % (i // 3900 + 1)] = ca[i:i + 3900]
    return env


#: What the form remembers for the next time: never the password.
FORM_KEY = "status_page.form"
FORM_FIELDS = ("server", "satom_url", "port", "ldap_kind", "ldap_tls", "ldap_hosts", "ldap_base",
               "ldap_bind_dn", "ldap_group", "ldap_users", "ca_pem")


def run_on(app, slug: str, cred_id, action: str, form, *, user, provided: dict) -> dict:
    """Install, check or remove on a server of the Web Server Manager, as a job
    with that person's credential and permissions. ``{job_id, run_id}``."""
    from . import settings_store as store
    from . import wsm as W
    if action not in ("install", "check", "remove"):
        raise StatusPageError("Unknown action.")
    env, fresh = {}, False
    if action == "install":
        if not gw.load().get("status_servers"):
            raise StatusPageError("First save, above, the address of that server and which "
                                  "services it shows.")
        env = environment(form)              # refused before a token is made
        fresh = bool(form.get("new_token")) or not has_token(slug)
        store.set_json(FORM_KEY, {k: str(form.get(k) or "") for k in FORM_FIELDS})

    new = None
    if fresh:
        new, env["SATOM_TOKEN"] = _new_token(slug, user)
    try:
        out = W.start_job(app, slug, cred_id, "script.run", {
            "interpreter": "bash", "content": installer(), "cwd": "/", "env": env, "timeout": 900,
            "args": [] if action == "install" else ["--" + action]},
            user=user, run_as="root", provided=provided, run_kind="script",
            title="Status page: %s on %s" % (action, slug), run_meta={"interpreter": "bash"})
    except Exception:       # refused: the token that works today stays
        if new is not None:
            db.session.delete(new)
            db.session.commit()
        raise
    if new is not None or action == "remove":
        for t in _tokens(slug):
            t.revoked = t is not new
        db.session.commit()
    return out


def token_name(slug: str) -> str:
    return "Status page on %s" % slug


def _tokens(slug: str) -> list:
    return ApiToken.query.filter_by(name=token_name(slug), revoked=False).all()


def _new_token(slug: str, owner) -> tuple:
    got = mint_token(name=token_name(slug), owner=owner, scopes=["read"], product="global",
                     capabilities=[CAPABILITY], app_ids=[], created_by=owner.username,
                     expires_at=datetime.utcnow() + timedelta(days=TOKEN_DAYS))
    db.session.commit()
    return got


def has_token(slug: str) -> bool:
    """A token that server already used: an update of the page keeps it."""
    now = datetime.utcnow()
    return any(t.last_used_at and (t.expires_at is None or t.expires_at > now)
               for t in _tokens(slug))
