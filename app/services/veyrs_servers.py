"""The VEYRS client on the Linux servers SATOM manages, and what VEYRS knows about them.

SATOM keeps no copy of the client (owner request, 2026-12-30). *Install* and *Update* ask
VEYRS for the install script of that one server and run it as root over the server's own
SSH credential, so what lands there is always what VEYRS ships at that moment; *Remove*
runs the steps VEYRS names. Every call carries the pairing code of the connection, and
VEYRS refuses them until an administrator turns on *Linux servers of SATOM* there.

What VEYRS knows (client, open findings, last scan) is read by the 10-minute check, after
each action and on *Refresh*, and kept: opening a page never calls VEYRS.

The script carries the new credential of the client. It exists only in the worker: the
operation log leaves ``content`` out, and the output is blanked of it.
"""
from __future__ import annotations

import re
import time

from ..extensions import db
from . import settings_store as store
from . import veyrs_link as L
from . import wsm as W
from . import wsm_transport as T
from .studio_examples import WEB_CONN

PATH = "/api/v1/agents/self/satom/servers"
K_KNOWN = "integrations.veyrs.servers"        # JSON: VEYRS's last answer, by host
K_CLIENT = "wsm.veyrs."                       # + slug, JSON: what SATOM installed there
ACTIONS = ("install", "remove")
OLDER = "This VEYRS does not manage Linux servers of SATOM (needs VEYRS 0.131.0 or later)"
MAX_HOSTS = 500


class VeyrsJobError(Exception):
    """An install, update or removal that did not end as asked."""


def _config() -> dict:
    cfg = L.config(reveal=True)
    if not (cfg["enabled"] and cfg["url"] and cfg["code"]):
        raise ValueError("Connect VEYRS first: Settings > Integrations > VEYRS.")
    return cfg


def _ask(what: str, body: dict, timeout: float = 30.0) -> dict:
    return L.ask(_config(), PATH + what, body, older=OLDER, timeout=timeout)


def refresh() -> dict:
    """Read what VEYRS knows about every server and keep it. A failed read keeps the
    last answer and says why."""
    known = store.get_json(K_KNOWN, None) or {}
    hosts = [c.host for c in W.servers() if c.slug != WEB_CONN]
    try:
        got = {"client": {}, "scanner": None, "servers": {}}
        for i in range(0, len(hosts), MAX_HOSTS):
            part = _ask("", {"hosts": hosts[i:i + MAX_HOSTS]})
            got = {**part, "servers": {**got["servers"], **part["servers"]}}
        known = {**got, "error": ""}
    except ValueError as exc:
        known = {**known, "error": str(exc)}
    known["at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    store.set_json(K_KNOWN, known)
    return known


def state(c) -> dict | None:
    """The VEYRS card of one server, from what is kept; None while VEYRS is not connected."""
    cfg = L.config()
    if not cfg["enabled"] or c.slug == WEB_CONN:
        return None
    known = store.get_json(K_KNOWN, None) or {}
    row = (known.get("servers") or {}).get(c.host) or {}
    ours = store.get_json(K_CLIENT + c.slug, None) or {}
    release, client = known.get("client") or {}, row.get("client")
    # A client somebody installed by hand has no record here: its version decides.
    outdated = bool(client and release) and (
        ours["sha256"] != release["sha256"] if ours.get("sha256")
        else bool(client.get("version")) and client["version"] != release["version"])
    return {"url": cfg["url"], "at": known.get("at") or "", "error": known.get("error") or "",
            "scanner": known.get("scanner") or "", "release": release.get("version") or "",
            "client": client, "outdated": outdated, "asset": row.get("asset"),
            "findings": row.get("findings") or {}, "scan": row.get("scan"),
            "installed_at": ours.get("at") or "", "installed_by": ours.get("by") or ""}


def scan(c, *, user) -> dict:
    """Ask VEYRS for one nuclei scan of the server. It changes nothing on it, so it does
    not need *Allow changes*; it does need whoever manages the whole server."""
    W.check_op(user, "script.run", elevated=False)
    W.scope_gate(user, c, "script.run", {})
    got = _ask("/scan", {"host": c.host, "name": c.name, "by": user.username})
    from .audit import log_action
    log_action("wsm.veyrs.scan", target=c.slug, extra={"queued": got.get("queued"),
                                                       "scanner": got.get("scanner")})
    refresh()
    return got


def start(app, slug: str, cred_id, action: str, *, user, provided: dict | None = None) -> dict:
    """Install (or update) or remove the client as a job with steps. Every policy check
    happens in the request (:func:`wsm.root_job_gate`)."""
    from . import jobs
    if action not in ACTIONS:
        raise W.WsmDenied("unknown action %s" % action)
    provided = provided or {}
    c = W.server(slug)
    cred = W.root_job_gate(c, cred_id, ["script.run"], "the VEYRS client", user=user,
                           provided=provided)
    try:
        _config()
    except ValueError as exc:
        raise W.WsmDenied(str(exc)) from None
    uid, cid = user.id, cred.id
    title = ("Install the VEYRS client on %s" if action == "install"
             else "Remove the VEYRS client from %s") % c.name
    job = jobs.create_job("wsm_veyrs_" + action, title, by=user.username,
                          meta={"server": slug, "action": action})

    def worker(app_, job_id):
        from ..models import User
        from . import job_progress
        job_progress.bind(job_progress.JobSink(job_id, exclusive=False))
        try:
            with app_.app_context():
                return run(slug, cid, action, user=db.session.get(User, uid), provided=provided)
        except VeyrsJobError as exc:
            jobs.finish_error(job_id, str(exc)[:W.AGENT_ERROR_MAX])
            raise
        finally:
            job_progress.unbind()

    jobs.run_async(app, job["id"], worker)
    return {"job_id": job["id"]}


def run(slug: str, cred_id, action: str, *, user, provided: dict | None = None) -> dict:
    """The body of the job. Root first: VEYRS replaces the credential of the client when it
    hands out the script, so it is asked only when the script can really run."""
    from .audit import log_action
    c, by, error, sha = W.server(slug), user.username, "", ""
    cfg, target = _config(), {"host": c.host, "name": c.name, "by": by}
    before = (state(c) or {}).get("client")
    try:
        W._astep("Signing in to %s and becoming root (sudo)" % c.host, 5)
        who = W.execute(slug, cred_id, "whoami", {}, user=user, run_as="root",
                        provided=provided)["who"]
        if who.get("uid") != 0:
            raise VeyrsJobError("the credential did not become root on %s" % c.name)
        if action == "install":
            W._astep("Asking VEYRS for the client of this server", 20)
            got = _ask("/client", target)
            sha, script, args = got["sha256"], got["script"], [cfg["url"]]
            W._astep("Installing client %s (SHA-256 %s…) and sending the first report"
                     % (got["version"], sha[:12]), 35)
        else:
            W._astep("Asking VEYRS how its client is removed", 20)
            script, args = _ask("", {"hosts": [c.host]})["client"]["remove"], []
            W._astep("Removing the client", 35)
        res = W.execute(slug, cred_id, "script.run",
                        {"interpreter": "sh", "content": script, "args": args, "timeout": 600},
                        user=user, run_as="root", provided=provided, timeout=660)["result"]
        text = _output(res, script)
        if res.get("exit_code") != 0:
            raise VeyrsJobError(_why(c, text, action))
        W._astep(text.splitlines()[-1] if action == "install" and text else "Removed", 80)
        if action == "install":
            store.set_json(K_CLIENT + slug, {"sha256": sha, "version": got["version"], "by": by,
                                             "at": time.strftime("%Y-%m-%d %H:%M:%S")})
        else:
            store.set_str(K_CLIENT + slug, "")
            _ask("/client/removed", target)
        refresh()
        return {"ok": True, "output": text}
    except (VeyrsJobError, ValueError, KeyError, W.WsmDenied, W.NeedSecret, T.WsmError) as exc:
        error = "VEYRS sent an answer without %s" % exc if isinstance(exc, KeyError) else str(exc)
        W._astep("FAILED: " + error, None, ok=False)
        if sha and not before:          # a first install that failed leaves nothing in VEYRS
            try:
                _ask("/client/removed", target)
            except ValueError:
                pass                    # shown there as a client that never reported
        refresh()
        raise VeyrsJobError(error) from None
    finally:
        log_action("wsm.veyrs." + action, target=slug,
                   extra={"ok": not error, "sha256": sha[:16], "error": error[:200]})


def _output(res: dict, script: str) -> str:
    """What the script said, without the credential it carries."""
    text = "\n".join(x.strip() for x in (res.get("stdout"), res.get("stderr")) if x and x.strip())
    token = re.search(r"^TOKEN='?([^'\s]+)", script, re.M)
    return text.replace(token[1], "***") if token else text


def _why(c, text: str, action: str) -> str:
    out = "%s: %s" % (c.name, text[-1500:] or "the script ended with an error and said nothing")
    if "certificate" in text.lower():
        out += (". This server does not trust the certificate of VEYRS: add its CA to the "
                "server, and use the VEYRS host name in Settings > Integrations")
    if action == "install" and store.get_json(K_CLIENT + c.slug, None):
        out += ". The client that was there stops reporting until an update works"
    return out
