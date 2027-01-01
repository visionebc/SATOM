"""FortiADC attack log (WAF) — read over REST, shaped like the FortiWeb rows.

Sentinel and Scout's WAF rung were built on the FortiWeb attack log
(:mod:`app.services.attack_log`). This module is the FortiADC counterpart, and
its one job is to hand those consumers rows they already understand, so neither
of them grows a second branch for "which product wrote this line".

Everything below was MEASURED, not read from documentation — on fortiadc12
(FortiADC-KVM 7.6.7 build0676) and fortiadc13 (8.0.4 build0136) on 2026-11-26,
after sending SQL injection and XSS requests through a virtual server bound to
the ``High-Level-Security`` WAF profile. Both builds answered identically.

The endpoint and its protocol (from the 8.0.4 GUI bundle, ``LogDataService``)
----------------------------------------------------------------------------
``POST /api/log_report/logs`` with query ``type=attack&subType=waf
&filename=all_files&vdom=<vdom>&refresh=1`` and TWO calls:

1. ``action=add``    body ``{"search": []}``          — opens the query
2. ``action=server`` body ``{"start", "length", "search": {"value": "",
   "regex": false}, "draw": 1}``                      — returns the rows

Skipping step 1 returns ``{"finished": 1, "payload": []}`` — a perfectly
well-formed EMPTY answer for a device whose log holds entries. That was the
first thing measured, and it is the reason this module refuses to guess: an
empty list from a misspoken protocol reads exactly like "no attacks".
``finished == 0`` means the device is still searching; the GUI polls with
``refresh=0`` and so does :func:`recent`.

Two traps this module exists to close
-------------------------------------
* **Attack logging ships DISABLED.** A fresh FortiADC has ``config log setting
  local`` → ``attack-log-status disable`` (REST: ``attack: disable``). Its log then answers with zero rows
  for ever, and zero rows is what a quiet, healthy appliance also returns.
  :func:`recent` reads the setting first and raises
  :class:`AdcAttackLogUnavailable` naming it — absence is never health.
* **No epoch on the row.** FortiADC writes ``date`` + ``time`` in the
  appliance's OWN timezone (PST on the lab boxes) and nothing else. Sentinel's
  dedup key is bucketed to the second, so stamping rows with "now" would turn
  every sweep into a fresh copy of the same attacks. The device's offset is
  read from ``/api/system_time_manual`` (``system_dateTime``, its local clock)
  against UTC and rounded to 15 minutes — every real zone offset is a multiple
  of 15 minutes, and rounding keeps the offset identical across sweeps so the
  derived ``rel_time`` (epoch seconds) is stable.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone


LOGS_PATH = "/api/log_report/logs"
LOG_SETTING_PATH = "/api/log_setting_local"
CLOCK_PATH = "/api/system_time_manual"

#: The REST spelling of ``config log setting local``. NOT the CLI's
#: ``attack-log-status``: the REST answer (measured on both builds) is
#: ``{"status", "attack", "attack_category": "ddos ipreputation waf …"}``, the
#: same three keys the GUI checks before it warns that OWASP logs are off.
ATTACK_LOG_SWITCH = "attack"

#: How long :func:`recent` waits on a device that answers ``finished: 0``.
#: Bounded: a scheduled sweep must never outlive its own interval.
POLL_ATTEMPTS = 8
POLL_DELAY_S = 1.5

_OFFSET_STEP_S = 15 * 60

#: ``msg`` carries the module and check type as quoted labels:
#: ``"Attack ID: 1020020001 Module: "Heuristic SQL/XSS Injection Detection"
#: Check Type: "XSS Injection Detection" Desc: "Cross Site Scripting Attack""``.
_MSG_FIELD = re.compile(r'(Module|Check Type|Desc):\s*"([^"]*)"')


class AdcAttackLogError(RuntimeError):
    """The attack log could not be read. Never an empty list in disguise."""


class AdcAttackLogUnavailable(AdcAttackLogError):
    """The device is reachable but is not writing an attack log."""


# --------------------------------------------------------------------------- #
#  Pure helpers — testable without an appliance                                 #
# --------------------------------------------------------------------------- #
def utc_offset(device_local: str, utc_now: datetime) -> timedelta:
    """``device clock − UTC``, rounded to the nearest 15 minutes.

    ``device_local`` is the device's ``system_dateTime`` (``%Y-%m-%d %H:%M:%S``,
    local, naive). ``utc_now`` is naive UTC taken at the same moment.
    """
    local = datetime.strptime(str(device_local).strip(), "%Y-%m-%d %H:%M:%S")
    secs = (local - utc_now).total_seconds()
    return timedelta(seconds=round(secs / _OFFSET_STEP_S) * _OFFSET_STEP_S)


def row_epoch(row: dict, offset: timedelta) -> int | None:
    """Epoch seconds of one row from its local ``date`` + ``time``."""
    d, t = str(row.get("date") or "").strip(), str(row.get("time") or "").strip()
    if not d or not t:
        return None
    try:
        local = datetime.strptime(f"{d} {t}", "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    return int((local - offset).replace(tzinfo=timezone.utc).timestamp())


def msg_fields(msg: str) -> dict:
    """``Module`` / ``Check Type`` / ``Desc`` out of a FortiADC ``msg``."""
    return {k: v.strip() for k, v in _MSG_FIELD.findall(str(msg or ""))}


def to_common(row: dict, offset: timedelta) -> dict:
    """One FortiADC row → the field names the FortiWeb consumers read.

    ADDITIVE: every device key is kept as written, so the evidence an operator
    opens is still the appliance's own line. Only names those consumers look
    for are added, and only when the device did not write them itself.
    """
    out = dict(row or {})
    parts = msg_fields(out.get("msg"))
    epoch = row_epoch(out, offset)
    if epoch is not None and not out.get("rel_time"):
        out["rel_time"] = str(epoch)
    fill = {
        "main_type": parts.get("Module") or out.get("subtype") or "",
        "sub_type": parts.get("Check Type") or out.get("subcat") or "",
        "signature_subclass": parts.get("Desc") or "",
        "signature_id": out.get("sigid") or "",
        "severity_level": out.get("severity") or "",
        "http_agent": out.get("user_agent") or "",
    }
    for key, value in fill.items():
        if value and not out.get(key):
            out[key] = value
    return out


# --------------------------------------------------------------------------- #
#  Device reads — ONE session for the whole read                                #
# --------------------------------------------------------------------------- #
#
# The device keeps a log query PER SESSION. Measured on both builds: opening a
# fresh login for each of ``add`` and ``server`` (what ``adc_ops.rest_call``
# does — one client per call) returned the 8 logged attacks on roughly every
# other attempt and a well-formed ``finished: 1`` with ZERO rows on the rest;
# the same two calls on one session returned 8 rows 18 times out of 18. An
# intermittent empty answer is the worst failure this reader could have — it
# is indistinguishable from a quiet appliance — so every call below goes
# through the single client :func:`recent` opens.
def _vdom(appliance) -> str:
    return str(getattr(appliance, "vdom", "") or "").strip() or "root"


def _client(appliance):
    from ..clients.fortiadc import FortiADCClient
    return FortiADCClient(appliance, timeout=20.0)


def _call(client, method: str, path: str, *, params=None, body=None):
    """``payload`` of one call on the session, or raise :class:`AdcAttackLogError`."""
    from ..clients.fortiadc import FortiADCClient
    kw = {"params": params or None}
    if body is not None:
        kw["json"] = body
    try:
        resp = client._api(method.upper(), path, **kw)
    except Exception as exc:  # noqa: BLE001 -- a dead device is an answer
        raise AdcAttackLogError(f"{type(exc).__name__}: {exc}") from None
    err = FortiADCClient._device_error(resp)
    if err:
        raise AdcAttackLogError(f"{path} refused: {err}")
    try:
        return FortiADCClient._payload(resp)
    except Exception as exc:  # noqa: BLE001
        raise AdcAttackLogError(
            f"{path}: unparseable response body ({type(exc).__name__})") from None


def logging_gap(client, subtype: str = "waf") -> str:
    """Why the device is NOT writing this attack log, or ``""`` when it is.

    Three switches, all of which must hold — the GUI's own test: local logging
    ``status``, the ``attack`` log, and ``subtype`` among ``attack_category``.
    Raises :class:`AdcAttackLogError` when the settings cannot be read: an
    unreadable setting is not an enabled one.
    """
    payload = _call(client, "GET", LOG_SETTING_PATH)
    if not isinstance(payload, dict):
        raise AdcAttackLogError("the log settings answered in an unknown shape")
    if str(payload.get("status") or "").strip().lower() != "enable":
        return "local logging is disabled (Log Setting › Local: Status)"
    if str(payload.get(ATTACK_LOG_SWITCH) or "").strip().lower() != "enable":
        return "the attack log is disabled (Log Setting › Local: Attack Log)"
    cats = str(payload.get("attack_category") or "").split()
    if subtype and subtype not in cats:
        return (f"'{subtype}' is not among the logged attack categories "
                f"({' '.join(cats) or 'none'})")
    return ""


def _utcnow() -> datetime:
    """Naive UTC now. One seam, so the offset arithmetic is testable."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def device_offset(client) -> timedelta:
    """The device's UTC offset, measured now."""
    payload = _call(client, "GET", CLOCK_PATH)
    if not isinstance(payload, dict) or not payload.get("system_dateTime"):
        raise AdcAttackLogError(
            "could not read the appliance clock, so its log times cannot be "
            "placed in UTC: no system_dateTime in the answer")
    return utc_offset(payload["system_dateTime"], _utcnow())


def _page(client, params: dict, body: dict) -> dict:
    payload = _call(client, "POST", LOGS_PATH, params=params, body=body)
    # The endpoint answers ``{"data": {"finished", "payload"}, "draw"}`` and the
    # client's envelope reader unwraps ``data``; accept either depth.
    if isinstance(payload, dict) and "finished" not in payload \
            and isinstance(payload.get("data"), dict):
        payload = payload["data"]
    if not isinstance(payload, dict):
        raise AdcAttackLogError("the attack log answered in an unknown shape")
    return payload


def recent(appliance, limit: int = 50, subtype: str = "waf",
           client=None) -> list[dict]:
    """Newest attack-log rows, in the FortiWeb field vocabulary.

    Raises :class:`AdcAttackLogUnavailable` when the device has attack logging
    switched off, and :class:`AdcAttackLogError` for any read it could not
    complete. Never returns ``[]`` for a failure.
    """
    client = client if client is not None else _client(appliance)
    gap = logging_gap(client, subtype)
    if gap:
        raise AdcAttackLogUnavailable(
            f"the appliance is not writing this attack log: {gap} — an empty "
            "log here would say nothing about attacks")
    offset = device_offset(client)
    limit = max(1, min(int(limit or 50), 1000))
    base = {"type": "attack", "subType": subtype, "filename": "all_files",
            "refresh": "1", "vdom": _vdom(appliance)}
    _page(client, dict(base, action="add"), {"search": []})
    params = dict(base, action="server")
    body = {"start": 0, "length": limit,
            "search": {"value": "", "regex": False}, "draw": 1}
    for _ in range(POLL_ATTEMPTS):
        page = _page(client, params, body)
        if page.get("finished") == 0:
            params["refresh"] = "0"
            time.sleep(POLL_DELAY_S)
            continue
        rows = page.get("payload")
        if not isinstance(rows, list):
            raise AdcAttackLogError("the attack log returned no row list")
        return [to_common(r, offset) for r in rows[:limit]
                if isinstance(r, dict)]
    raise AdcAttackLogError(
        f"the appliance was still searching its log after {POLL_ATTEMPTS} "
        "polls — the result is incomplete, so none of it is used")


#: Most rows one read may ask for. 5,000 were answered in 0.4 s; 6,000 come back
#: as an empty list, and so does every ``start`` other than 0 (fortiadc15,
#: 8.0.4, 2026-12-30): there is no second page.
TRAFFIC_MAX_ROWS = 5000


def traffic_gap(client) -> str:
    """Why the device writes no HTTP traffic log, or ``""``."""
    p = _call(client, "GET", LOG_SETTING_PATH)
    if not isinstance(p, dict):
        raise AdcAttackLogError("the log settings answered in an unknown shape")
    if str(p.get("status") or "").strip() != "enable":
        return "Log Setting › Local: Status is off"
    if str(p.get("traffic") or "").strip() != "enable":
        return "Log Setting › Local: Traffic is off"
    if "slb" not in str(p.get("traffic_category") or "").split():
        return "Log Setting › Local: Traffic Category does not include SLB"
    return ""


def traffic_rows(appliance, *, policy: str = "", after_id: int = 0, since_epoch: int = 0,
                 limit: int = TRAFFIC_MAX_ROWS, client=None) -> tuple[list[dict], bool]:
    """HTTP traffic-log rows, newest first: ``(rows, cut)`` like the FortiWeb
    reader, each with ``rel_time`` added. ``cut`` = the log may hold more."""
    client = client if client is not None else _client(appliance)
    offset = device_offset(client)
    limit = max(1, min(int(limit), TRAFFIC_MAX_ROWS))
    base = {"type": "traffic", "subType": "slb_http", "filename": "all_files",
            "refresh": "1", "vdom": _vdom(appliance)}
    search = [{"property": "policy", "operator": "contains",
               "value": {"exclude": False, "val1": policy, "val2": ""}}] if policy else []
    _page(client, dict(base, action="add"), {"search": search})
    params = dict(base, action="server")
    for _ in range(POLL_ATTEMPTS):
        page = _page(client, params, {"start": 0, "length": limit, "search": search, "draw": 1})
        if page.get("finished") == 0:
            params["refresh"] = "0"
            time.sleep(POLL_DELAY_S)
            continue
        rows = page.get("payload")
        if not isinstance(rows, list):
            raise AdcAttackLogError("the traffic log returned no row list")
        out = []
        for r in rows:
            if policy and r.get("policy") != policy:
                continue
            r = dict(r, rel_time=str(row_epoch(r, offset) or 0))
            if int(r.get("msg_id") or 0) <= after_id or int(r["rel_time"]) < since_epoch:
                return out, False
            out.append(r)
        return out, len(rows) >= limit
    raise AdcAttackLogError("the appliance was still searching its log")


__all__ = ["traffic_gap", "traffic_rows", "TRAFFIC_MAX_ROWS", "AdcAttackLogError", "AdcAttackLogUnavailable", "recent",
           "logging_gap", "device_offset", "utc_offset", "row_epoch",
           "msg_fields", "to_common", "LOGS_PATH", "LOG_SETTING_PATH",
           "CLOCK_PATH", "ATTACK_LOG_SWITCH"]
