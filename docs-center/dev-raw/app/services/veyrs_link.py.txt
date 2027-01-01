"""Settings → Integrations → VEYRS: report this SATOM's installed software to
VEYRS, so VEYRS matches it to CVEs.

The operator types three things: Enabled, the VEYRS address and the pairing
code VEYRS showed once (Administration → SATOM there). The code is the token
of an inventory-only VEYRS agent whose allowlist is exactly the SATOM node
IPs; SATOM sends ``POST /api/v1/agents/self/inventory`` with it, one call per
node:

* every OS package the package manager has on record (dpkg / rpm), with the
  upstream version CVE ranges are written in and the verbatim distro string;
* every Python distribution of the venv that runs the app;
* the third-party browser files the console serves (vendor MANIFEST);
* components SATOM installs outside the package manager (VictoriaMetrics…),
  by the version their binary reports.

The standby answers over the node-to-node channel it already uses for the
Installed software card; a standby that does not answer is reported as such,
never as "same as here". Nothing is installed on either node, and no VEYRS
call happens while rendering a page: only "Send now", the daily task
(scheduled action ``veyrs_inventory``), the nuclei-request check (scheduled
action ``veyrs_status``, every 10 minutes) and the Allow / Revoke buttons talk
to VEYRS.

Nuclei scans (VEYRS 0.92.0+): VEYRS scans THIS SATOM only when its operator
asks for it AND an admin here allows it with one click. The permission is
SATOM's: ``POST /api/v1/agents/self/satom`` sends it (same pairing code) and
the answer says whether VEYRS is asking, from which addresses it scans and
how the last scan went. While allowed, failed sign-ins from those addresses
do not lock accounts (auth.routes); every other address is treated as usual.

WAF attacks (VEYRS 0.124.0+): the attacks Sentinel already read from the FortiWeb
and FortiADC appliances go to VEYRS every 2 minutes (scheduled action
``veyrs_events``) with the same pairing code, and so does what an operator decided
about a machine learning detection. VEYRS never contacts those appliances and SATOM
stays the one that responds. What was not taken is sent again.

Devices (VEYRS 0.131.0+): the list of the devices of every ADOM and of the Linux
servers, without any credential. Somebody in VEYRS chooses which of them become assets
(Asset sources). It goes with the 10-minute check when it changed, once a day, and on
Send now. The VEYRS client on the Linux servers is ``services.veyrs_servers``.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import socket
import sys
import time
from typing import Any, Mapping
from urllib.parse import urlsplit

import httpx

from . import settings_store as store
from . import outbound_proxy, trust_store

logger = logging.getLogger(__name__)

K_ENABLED = "integrations.veyrs.enabled"
K_URL = "integrations.veyrs.url"
K_CODE = "integrations.veyrs.code"            # Fernet-encrypted, NEVER plain
K_VERIFY_TLS = "integrations.veyrs.verify_tls"
K_LAST = "integrations.veyrs.last"            # JSON: the last send, per node
K_NUCLEI_ALLOWED = "integrations.veyrs.nuclei_allowed"
K_NUCLEI = "integrations.veyrs.nuclei"        # JSON: last VEYRS answer + checked_at/error

K_EVENTS = "integrations.veyrs.events"        # JSON: cursor (sentinel_event.id) + last result
K_DEVICES = "integrations.veyrs.devices"      # JSON: hash of the list VEYRS has + last result

INVENTORY_PATH = "/api/v1/agents/self/inventory"
TASK_ACTION = "veyrs_inventory"
TASK_NAME = "VEYRS inventory report"
TASK_TIME = "04:30"
STATUS_PATH = "/api/v1/agents/self/satom"
STATUS_ACTION = "veyrs_status"
STATUS_NAME = "VEYRS nuclei scan requests"
STATUS_EVERY_MIN = 10
EVENTS_PATH = "/api/v1/agents/self/satom/events"
EVENTS_ACTION = "veyrs_events"
EVENTS_NAME = "VEYRS WAF attacks"
EVENTS_EVERY_MIN = 2
EVENTS_BATCH = 200
EVENTS_MAX_BATCHES = 10
DEVICES_PATH = "/api/v1/agents/self/satom/devices"
TIMEOUT = httpx.Timeout(120.0, connect=5.0)   # VEYRS correlates before answering
_MAX_DETAIL = 300


# --------------------------------------------------------------------------- #
#  config                                                                       #
# --------------------------------------------------------------------------- #
def _truthy(value: Any) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def normalise_url(raw: Any) -> str:
    """An IP or host name becomes ``https://<it>``; a URL keeps its scheme."""
    text = str(raw or "").strip().rstrip("/")
    if not text:
        return ""
    if "://" not in text:
        text = "https://" + text
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("The VEYRS address must be an IP, a host name or an http(s) URL.")
    return "%s://%s" % (parts.scheme, parts.netloc)


def _decrypt(value: str) -> str:
    if not value:
        return ""
    try:
        from .encryption import decrypt
        return decrypt(value)
    except Exception:  # noqa: BLE001
        return ""


def last_result() -> dict | None:
    try:
        data = json.loads(store.get_str(K_LAST, "") or "null")
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def config(*, reveal: bool = False) -> dict[str, Any]:
    """``code`` is EMPTY unless ``reveal`` (only the send path asks for it)."""
    enc = store.get_str(K_CODE, "") or ""
    return {
        "enabled": _truthy(store.get_str(K_ENABLED, "0")),
        "url": (store.get_str(K_URL, "") or "").strip(),
        "has_code": bool(enc),
        "code": _decrypt(enc) if reveal else "",
        "verify_tls": _truthy(store.get_str(K_VERIFY_TLS, "1")),
        "last": last_result(),
        "nuclei_allowed": _truthy(store.get_str(K_NUCLEI_ALLOWED, "0")),
        "nuclei": nuclei_status(),
        "events": store.get_json(K_EVENTS, None),
        "devices": store.get_json(K_DEVICES, None),
    }


def nuclei_status() -> dict | None:
    try:
        data = json.loads(store.get_str(K_NUCLEI, "") or "null")
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def save_config(form: Mapping[str, Any]) -> None:
    """A blank code keeps the stored one; an absent ``verify_tls`` is left
    untouched (the form posts it explicitly). Validates before writing."""
    url = normalise_url(form.get("url")) if "url" in form else None
    code = str(form.get("code") or "").strip()
    if code and not re.fullmatch(r"[A-Za-z0-9_\-.]{16,512}", code):
        raise ValueError("That does not look like a VEYRS pairing code.")
    enabled = _truthy(form.get("enabled"))
    if enabled and not (url if url is not None else config()["url"]):
        raise ValueError("Enter the VEYRS address.")
    if enabled and not (code or config()["has_code"]):
        raise ValueError("Paste the pairing code VEYRS showed in Administration → SATOM.")
    if code:
        from .encryption import encrypt
        store.set_str(K_CODE, encrypt(code))
    store.set_str(K_ENABLED, "1" if enabled else "0")
    if url is not None:
        store.set_str(K_URL, url)
    if "verify_tls" in form:
        store.set_str(K_VERIFY_TLS, "1" if _truthy(form.get("verify_tls")) else "0")


def ensure_task(enabled: bool, who: str = "system"):
    """The daily send, the nuclei-request check and the attack send are
    ScheduledActions, so they are visible, runnable now and deletable from
    Scheduled Actions like any other job. ONE row each, by action; all follow
    the switch."""
    from ..models import ScheduledAction, db
    from .product_scope import stamp
    from .scheduler import compute_next_run

    rows = []
    for action, name, kind, spec in (
            (TASK_ACTION, TASK_NAME, "daily", {"time": TASK_TIME}),
            (STATUS_ACTION, STATUS_NAME, "interval", {"every": STATUS_EVERY_MIN, "unit": "minutes"}),
            (EVENTS_ACTION, EVENTS_NAME, "interval", {"every": EVENTS_EVERY_MIN, "unit": "minutes"})):
        row = (ScheduledAction.query.filter_by(action=action)
               .order_by(ScheduledAction.id.asc()).first())
        if row is None:
            if not enabled:
                rows.append(None)
                continue
            row = ScheduledAction(created_by=who, product=stamp() or "fortiweb",
                                  name=name, action=action, scope="admin",
                                  targets="[]", params="{}", schedule_kind=kind,
                                  schedule=json.dumps(spec), catch_up=False)
            db.session.add(row)
        row.enabled = bool(enabled)
        row.next_run = compute_next_run(row.schedule_kind, json.loads(row.schedule or "{}"),
                                        tz=store.tz_name())
        rows.append(row)
    db.session.commit()
    return rows[0]


# --------------------------------------------------------------------------- #
#  what is reported                                                             #
# --------------------------------------------------------------------------- #
def upstream_version(raw: str) -> str:
    """``1:3.0.15-1~deb12u1`` -> ``3.0.15``: drop the Debian epoch and the
    distro revision, the form NVD ranges use. The verbatim string travels as
    ``raw_version`` so a backported fix can be triaged."""
    value = (raw or "").strip()
    if ":" in value:
        value = value.split(":", 1)[1]
    return re.split(r"[-+~]", value, maxsplit=1)[0]


def os_release(path: str = "/etc/os-release") -> dict:
    values: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                key, _, val = line.strip().partition("=")
                if key:
                    values[key] = val.strip().strip('"')
    except OSError:
        pass
    return {"name": values.get("NAME") or values.get("ID") or "",
            "version": values.get("VERSION_ID") or ""}


def all_packages() -> dict[str, str]:
    """Every installed OS package, name -> verbatim version."""
    from . import software_inventory as inv
    family = inv._package_manager()  # noqa: SLF001 -- one probe, one place
    return inv._installed_packages(family, ["*"])  # noqa: SLF001


def node_report() -> dict:
    """THIS node's full picture, for VEYRS. Also served to the primary over
    the peer channel (``packages`` / ``os_release`` keys)."""
    from . import software_inventory as inv
    return {"os_release": os_release(), "packages": all_packages(),
            "inventory": inv.local_inventory(),
            "browser": inv.browser_assets(), "venv": sys.prefix}


def build_items(report: Mapping[str, Any]) -> list[dict]:
    items: list[dict] = []
    seen: set[str] = set()

    def add(product: str, raw: str, path: str | None = None) -> None:
        product, raw = (product or "").strip(), (raw or "").strip()
        if not product or not raw or product.lower() in seen:
            return
        seen.add(product.lower())
        item = {"product": product[:300], "version": upstream_version(raw)[:120] or None,
                "raw_version": raw[:200]}
        if path:
            item["install_path"] = path
        items.append(item)

    for name, raw in sorted((report.get("packages") or {}).items()):
        add(name.split(":")[0], raw)
    inv = report.get("inventory") or {}
    for comp in inv.get("components") or []:
        # Only what the package manager does not already account for
        # (VictoriaMetrics, a hand-built binary): its own version, its path.
        if isinstance(comp, dict) and comp.get("found") and not comp.get("package"):
            add(comp.get("key") or "", comp.get("version") or "", comp.get("path"))
    venv = report.get("venv") or None
    for pkg in inv.get("python") or []:
        if isinstance(pkg, dict):
            add(pkg.get("name") or "", pkg.get("version") or "", venv)
    for asset in report.get("browser") or []:
        if isinstance(asset, dict):
            add(asset.get("name") or "", asset.get("version") or "", "app/static/vendor")
    return items


def _peer_report(host: str) -> dict:
    """The standby's report over the node-to-node channel, or why not."""
    from . import node_security as nsec
    from . import self_update as su
    from . import software_inventory as inv
    try:
        st, raw, _secure = nsec.peer_get(host, inv.PEER_PATH, timeout=su._PEER_TIMEOUT)  # noqa: SLF001
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)[:_MAX_DETAIL]}
    if st is None:
        return {"error": nsec.unreachable_detail(host)}
    ans = su._peer_answer(raw)  # noqa: SLF001
    if not (200 <= int(st) < 300) or not isinstance(ans, dict) \
            or not isinstance(ans.get("inventory"), dict):
        return {"error": "HTTP %s" % st}
    if not isinstance(ans.get("packages"), dict):
        # A peer on an older release has no full package list yet; refuse
        # rather than send a partial list that would delete its OS packages
        # from VEYRS (each report replaces the previous one).
        return {"error": "the standby runs an older SATOM without the package list; "
                         "update it and send again"}
    return {"report": {"os_release": ans.get("os_release") or {},
                       "packages": ans["packages"], "inventory": ans["inventory"],
                       "browser": ans.get("browser") or [], "venv": ans.get("venv")}}


def _ip_of(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return socket.gethostbyname(host)


def _source_ip(url: str) -> str:
    """The address this node reaches VEYRS from = what VEYRS sees and checks
    against its allowlist (no packet is sent: a UDP connect picks the route)."""
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((_ip_of(parts.hostname or ""), port))
        return s.getsockname()[0]


def _redact(text: Any, code: str) -> str:
    s = "" if text is None else str(text)
    return (s.replace(code, "***") if code else s)[:_MAX_DETAIL]


def _post(url: str, code: str, verify: bool, target: str, report: Mapping) -> dict:
    rel = report.get("os_release") or {}
    body = {"target": target, "items": build_items(report), "replace": True,
            "operating_system": rel.get("name") or None, "os_version": rel.get("version") or None}
    try:
        r = httpx.post(url + INVENTORY_PATH, json=body, timeout=TIMEOUT, verify=trust_store.httpx_verify(verify),
                       headers={"X-Agent-Token": code}, **outbound_proxy.call_kwargs(url))
    except httpx.ConnectError as exc:
        hint = (" — the certificate does not match: use the VEYRS host name, or untick "
                "Verify TLS" if "CERTIFICATE_VERIFY_FAILED" in str(exc) else "")
        return {"ok": False, "items": len(body["items"]), "detail": _redact(exc, code) + hint}
    except httpx.HTTPError as exc:
        return {"ok": False, "items": len(body["items"]), "detail": _redact(exc, code)}
    if r.status_code == 200:
        data = r.json()
        return {"ok": True, "items": len(body["items"]), "asset": data.get("asset"),
                "matched": data.get("matched"), "unmatched": data.get("unmatched"),
                "detail": "VEYRS took %s items" % len(body["items"])}
    known = {401: "VEYRS rejected the pairing code (replaced or wrong)",
             403: "the connection is turned off in VEYRS",
             404: "no VEYRS inventory endpoint at this address (or its Scanning agents module is off)"}
    try:
        reason = r.json().get("detail")
    except ValueError:
        reason = None
    detail = known.get(r.status_code) or "VEYRS answered HTTP %s" % r.status_code
    if r.status_code == 422 and reason:
        detail = "VEYRS refused %s: %s" % (target, reason)
    return {"ok": False, "items": len(body["items"]), "detail": _redact(detail, code)}


def send_now() -> dict:
    """Report every node. ``ok`` only when EVERY node was taken; the result is
    stored for the card, with no secret in it."""
    cfg = config(reveal=True)
    if not cfg["enabled"]:
        return {"ok": False, "error": "The VEYRS connection is off.", "nodes": []}
    if not (cfg["url"] and cfg["code"]):
        return {"ok": False, "error": "Set the VEYRS address and the pairing code.", "nodes": []}
    from . import self_update as su

    nodes = []
    try:
        local = {"name": su.this_node_name(), "target": _source_ip(cfg["url"])}
    except OSError as exc:
        local = {"name": su.this_node_name(), "target": "",
                 "error": "cannot reach %s: %s" % (cfg["url"], exc)}
    local.update(_post(cfg["url"], cfg["code"], cfg["verify_tls"], local["target"], node_report())
                 if not local.get("error") else {"ok": False, "detail": local.pop("error")})
    nodes.append(local)
    for peer in su.peer_nodes():
        row = {"name": peer.get("name") or peer["host"], "target": ""}
        try:
            row["target"] = _ip_of(peer["host"])
        except OSError as exc:
            nodes.append({**row, "ok": False, "detail": "cannot resolve: %s" % exc})
            continue
        rep = _peer_report(peer["host"])
        row.update(_post(cfg["url"], cfg["code"], cfg["verify_tls"], row["target"], rep["report"])
                   if "report" in rep else {"ok": False, "detail": rep["error"]})
        nodes.append(row)
    result = {"ok": all(n["ok"] for n in nodes), "at": time.strftime("%Y-%m-%d %H:%M:%S"),
              "nodes": nodes}
    store.set_str(K_LAST, json.dumps(result))
    sync_status()
    send_devices(force=True)
    return result


def _add_missing_tasks() -> None:
    """A connection saved before a task existed gets it on its next contact with VEYRS."""
    from ..models import ScheduledAction
    have = {a for (a,) in ScheduledAction.query.filter(ScheduledAction.action.in_(
        (STATUS_ACTION, EVENTS_ACTION))).with_entities(ScheduledAction.action)}
    if have != {STATUS_ACTION, EVENTS_ACTION}:
        ensure_task(True)


# --------------------------------------------------------------------------- #
#  nuclei scans from VEYRS: the permission is SATOM's                           #
# --------------------------------------------------------------------------- #
def _satom_version() -> str | None:
    try:
        from ..version import app_version
        return app_version()
    except Exception:  # noqa: BLE001
        return None


def sync_status() -> dict:
    """Tell VEYRS whether nuclei scans are allowed here and keep its answer
    (``nuclei`` of the contract) for the card. ``ok`` = VEYRS answered 200."""
    cfg = config(reveal=True)
    if not (cfg["enabled"] and cfg["url"] and cfg["code"]):
        return {"ok": False, "error": "The VEYRS connection is off or not configured."}
    _add_missing_tasks()
    code = cfg["code"]
    out: dict[str, Any] = {"checked_at": time.strftime("%Y-%m-%d %H:%M:%S")}
    try:
        r = httpx.post(cfg["url"] + STATUS_PATH, timeout=httpx.Timeout(20.0, connect=5.0),
                       verify=trust_store.httpx_verify(cfg["verify_tls"]), headers={"X-Agent-Token": code},
                       **outbound_proxy.call_kwargs(cfg["url"]),
                       json={"nuclei_allowed": cfg["nuclei_allowed"],
                             "satom_version": _satom_version()})
    except httpx.HTTPError as exc:
        out.update(ok=False, error=_redact(exc, code))
    else:
        if r.status_code == 200:
            try:
                answer = (r.json() or {}).get("nuclei") or {}
            except ValueError:
                answer = None
            if isinstance(answer, dict):
                out.update(answer, ok=True, error=None)
            else:
                out.update(ok=False, error="VEYRS answered without a nuclei block")
        else:
            out.update(ok=False, unsupported=r.status_code == 404, error=_redact({
                401: "VEYRS rejected the pairing code (replaced or wrong)",
                403: "the connection is turned off in VEYRS",
                404: "This VEYRS does not offer nuclei scans (needs VEYRS 0.92.0 or later)",
            }.get(r.status_code, "VEYRS answered HTTP %s" % r.status_code), code))
    store.set_str(K_NUCLEI, json.dumps(out))
    return out


# --------------------------------------------------------------------------- #
#  WAF attacks                                                                  #
# --------------------------------------------------------------------------- #
def ask(cfg: Mapping, path: str, body: dict, *, older: str = "", timeout: float = 30.0) -> dict:
    """VEYRS's answer to a call with the pairing code, or raises ValueError with why not.
    ``older``: what a VEYRS without this endpoint (404) means."""
    try:
        r = httpx.post(cfg["url"] + path, json=body, timeout=httpx.Timeout(timeout, connect=5.0),
                       verify=trust_store.httpx_verify(cfg["verify_tls"]),
                       headers={"X-Agent-Token": cfg["code"]}, **outbound_proxy.call_kwargs(cfg["url"]))
        if r.status_code == 200:
            return r.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise ValueError(_redact(exc, cfg["code"])) from None
    try:
        reason = r.json().get("detail")
    except (ValueError, AttributeError):
        reason = None
    raise ValueError(_redact({
        401: "VEYRS rejected the pairing code (replaced or wrong)",
        404: older,
        403: reason and "VEYRS refused it: %s" % reason,
    }.get(r.status_code) or "VEYRS answered HTTP %s%s" % (
        r.status_code, ": %s" % reason if reason else ""), cfg["code"]))


def _field(value: Any) -> Any:
    return value[:4000] if isinstance(value, str) else value


def send_events() -> dict:
    """Send the attacks stored since the last send, then the verdicts VEYRS lacks.

    The cursor moves only over what VEYRS took. The first send starts one day back:
    VEYRS Sentinel judges recent events, not an archive.
    """
    from datetime import datetime, timedelta

    from ..models import Appliance, db
    from ..models_sentinel import SentinelEvent, SentinelIncident

    cfg = config(reveal=True)
    if not (cfg["enabled"] and cfg["url"] and cfg["code"]):
        return {"ok": False, "detail": "The VEYRS connection is off or not configured."}
    now = datetime.utcnow()
    state = store.get_json(K_EVENTS, None) or {}
    cursor, sent, judged, error = int(state.get("cursor") or 0), 0, 0, ""
    kinds = dict(db.session.query(Appliance.id, Appliance.kind))
    send = lambda body: ask(cfg, EVENTS_PATH, body,  # noqa: E731
                            older="This VEYRS does not take attacks (needs VEYRS 0.124.0 or later)")
    refs = lambda ids: dict(db.session.query(SentinelIncident.id, SentinelIncident.ref).filter(  # noqa: E731
        SentinelIncident.id.in_(ids)))
    try:
        for _ in range(EVENTS_MAX_BATCHES):
            # A sweep commits a device's rows together: the last half minute may still be open.
            rows = (SentinelEvent.query.filter(
                        SentinelEvent.id > cursor, SentinelEvent.source == "attack_log",
                        SentinelEvent.received_at < now - timedelta(seconds=30),
                        SentinelEvent.ts >= now - timedelta(days=1))
                    .order_by(SentinelEvent.id).limit(EVENTS_BATCH).all())
            if not rows:
                break
            ref = refs({r.incident_id for r in rows if r.incident_id})
            send({"events": [{
                "product": "fortiadc" if kinds.get(r.appliance_id) == "fortiadc" else "fortiweb",
                "device": r.device or "unknown", "incident": ref.get(r.incident_id, ""),
                "fields": {str(k): _field(v) for k, v in list(r.raw.items())[:200]
                           if v is None or isinstance(v, (str, int, float, bool))},
            } for r in rows]})
            cursor, sent = rows[-1].id, sent + len(rows)
            store.set_str(K_EVENTS, json.dumps({**state, "cursor": cursor}))
        # VEYRS may not have opened the incident yet: it names those, and they go again for a day.
        rows = (SentinelEvent.query.filter(
                    SentinelEvent.verdict != "", SentinelEvent.verdict_sent.is_(False),
                    SentinelEvent.incident_id.isnot(None),
                    SentinelEvent.verdict_at >= now - timedelta(days=1))
                .order_by(SentinelEvent.verdict_at).limit(EVENTS_BATCH).all())
        if rows:
            incs = {i.id: i for i in SentinelIncident.query.filter(
                SentinelIncident.id.in_({r.incident_id for r in rows}))}
            rows = [r for r in rows if r.incident_id in incs]
            missing = set(send({"verdicts": [{
                "incident": incs[r.incident_id].ref, "verdict": r.verdict,
                "by": r.verdict_by or "SATOM", "detail": (r.signature or "")[:500],
                "close": incs[r.incident_id].status == SentinelIncident.STATUS_FALSE_POSITIVE,
            } for r in rows]}).get("verdicts_unmatched") or [])
            for r in rows:
                r.verdict_sent = incs[r.incident_id].ref not in missing
                judged += r.verdict_sent
            db.session.commit()
    except ValueError as exc:
        error = str(exc)
    detail = error or "%d attack(s) and %d decision(s) sent" % (sent, judged)
    store.set_str(K_EVENTS, json.dumps({"cursor": cursor, "ok": not error, "detail": detail,
                                        "at": time.strftime("%Y-%m-%d %H:%M:%S")}))
    return {"ok": not error, "detail": detail, "sent": sent, "judged": judged}


# --------------------------------------------------------------------------- #
#  devices                                                                      #
# --------------------------------------------------------------------------- #
def devices() -> list[dict]:
    """Every device of every ADOM. A cluster is reported as its units, and a FortiWeb
    registered once per administrative domain is one device. Never a credential."""
    from ..models import Appliance, db
    from ..models_adom import Adom
    from . import wsm
    from .studio_examples import WEB_CONN
    names = dict(db.session.query(Adom.key, Adom.name))
    out: dict[tuple, dict] = {}
    for a in Appliance.query.filter_by(is_cluster=False).order_by(Appliance.id):
        adom = a.kind or "fortiweb"
        out.setdefault((adom, a.host.lower()), {
            "key": "appliance:%d" % a.id, "adom": adom, "adom_name": names.get(adom) or adom,
            "name": a.name, "host": a.host, "serial": a.serial or "", "model": a.model or "",
            "firmware": a.firmware or "", "zone": a.zone or ""})
    for c in wsm.servers():
        if c.slug != WEB_CONN:
            out["server", c.slug] = {"key": "server:" + c.slug, "adom": "linux",
                                     "adom_name": names.get("linux") or "Linux",
                                     "name": c.name, "host": c.host}
    return list(out.values())


def send_devices(*, force: bool = False) -> dict:
    """Send the device list when it changed, or once a day. What VEYRS did not take
    goes again with the next check."""
    cfg = config(reveal=True)
    if not (cfg["enabled"] and cfg["url"] and cfg["code"]):
        return {"ok": False, "detail": "The VEYRS connection is off or not configured."}
    rows, last = devices(), store.get_json(K_DEVICES, None) or {}
    digest = hashlib.sha256(json.dumps([cfg["url"], rows], sort_keys=True).encode()).hexdigest()
    if not rows or not force and last.get("ok") and last.get("hash") == digest \
            and time.time() - last.get("ts", 0) < 86400:
        return last
    out = {"at": time.strftime("%Y-%m-%d %H:%M:%S"), "ts": int(time.time()), "hash": digest}
    try:
        got = ask(cfg, DEVICES_PATH, {"devices": rows}, timeout=60.0,
                  older="This VEYRS does not take devices (needs VEYRS 0.131.0 or later)")
        out.update(ok=True, detail="%d devices sent; %d chosen in VEYRS" % (
            got.get("devices") or 0, got.get("selected") or 0 if got.get("enabled") else 0))
    except ValueError as exc:
        out.update(ok=False, detail=str(exc))
    store.set_json(K_DEVICES, out)
    return out


def set_nuclei_allowed(allowed: bool) -> dict:
    store.set_str(K_NUCLEI_ALLOWED, "1" if allowed else "0")
    return sync_status()


def scanner_addresses() -> list[str]:
    """The addresses VEYRS scans from -- only while the connection is on, an
    admin here allowed it AND VEYRS's last answer is asking for it."""
    if not (_truthy(store.get_str(K_ENABLED, "0"))
            and _truthy(store.get_str(K_NUCLEI_ALLOWED, "0"))):
        return []
    st = nuclei_status() or {}
    if not (st.get("ok") and st.get("requested")):
        return []
    out = []
    for raw in st.get("scanner_addresses") or []:
        try:
            out.append(str(ipaddress.ip_address(str(raw).strip())))
        except ValueError:
            continue
    return out


def is_scanner_ip(ip: str | None) -> bool:
    """Fail closed: any problem reading the state means NOT the scanner."""
    try:
        return bool(ip) and str(ipaddress.ip_address(ip)) in scanner_addresses()
    except Exception:  # noqa: BLE001
        return False
