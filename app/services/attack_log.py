"""Attack-log read layer — the GUI-session path to a FortiWeb's ``alog``.

Why a GUI session and not the REST API: FortiWeb 7.6.8 exposes **no** documented
REST endpoint for the attack log. Every documented shape (``log/attack``,
``logquery``, ``monitor/log``, …) answers ``-20001 "The REST API has invalid
URL"``, and the CLI has no ``diagnose log`` verb — both verified live against
fortiweb08 (7.6.8 build1128) before this module was written. The appliance's own
GUI reads the log through an *internal* endpoint that only an authenticated GUI
session may call:

    GET /api/v2.0/log/logaccess.attack?log=alog.log&page=N&filter_offset=0&filter=<json>

That path is **undocumented**. It was recovered from the shipped Angular bundle
(``/ng/app/log/log_view/fwb-log-view.js`` → ``URLS_ATTACK``) and the filter shape
from ``Facets.makeFilters`` in ``app.min.js``. The cost is explicit and accepted:
a firmware upgrade may move it. :func:`search_by_msg_id` therefore distinguishes
"the endpoint answered and matched nothing" from "the endpoint is gone", because
those two are the same blank table on screen and mean opposite things — a silent
empty result would read as "no such attack" when the truth is "this integration
broke".

Read-only by construction: the only verbs here are login (POST ``/logincheck``,
which mints a session and mutates nothing) and GET on the log endpoint. Nothing
in this module can write appliance configuration.
"""
from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

import httpx

from . import job_progress

# A GUI session is expensive (a full auth round-trip) and FortiWeb caps concurrent
# admin sessions, so one login is reused across requests. The TTL is deliberately
# far below the appliance's own admin idle timeout: an expired cookie surfaces as
# a *login page* with HTTP 200, which JSON-decodes as garbage rather than as 401.
_SESSION_TTL_S = 300.0

# The log endpoint pages at 100 rows; a msg_id lookup is expected to match one.
_PAGE_SIZE = 100

# ``id-<device>-<msgid>`` — the reference the operator copies off the block page.
# The device segment may itself contain dashes (``id-fw-dmz-01-000000004117``),
# so the msg_id is anchored to the END and the device is whatever is between.
_REF_RE = re.compile(r'^\s*id-(?P<device>.+)-(?P<msg_id>[0-9]+)\s*$', re.IGNORECASE)

# FortiWeb writes msg_id zero-padded to 12 digits. An operator reading one off a
# screen drops the leading zeros; both must find the same row.
_MSG_ID_WIDTH = 12


class AttackLogError(RuntimeError):
    """The device could not be asked. NEVER raised for 'no rows matched'."""


class AttackLogUnavailable(AttackLogError):
    """The internal log endpoint did not answer in its documented shape.

    Distinct from :class:`AttackLogError` because this one means the *integration*
    is broken (firmware moved the endpoint), not that the box is down. The UI says
    so out loud instead of rendering an empty table.
    """


@dataclass
class LogReference:
    """A parsed ``id-<device>-<msgid>`` block-page reference."""

    raw: str
    msg_id: str
    device: str = ''
    #: True when the operator pasted a full reference (so we know the appliance);
    #: False when they typed a bare msg_id and must pick the device themselves.
    has_device: bool = False


@dataclass
class _Session:
    client: httpx.Client
    created: float = field(default_factory=time.monotonic)

    def expired(self) -> bool:
        return (time.monotonic() - self.created) > _SESSION_TTL_S


_sessions: dict[str, _Session] = {}
_sessions_lock = threading.Lock()


def parse_reference(text: str) -> LogReference:
    """Split what the operator pasted into (device, msg_id).

    Accepts the full ``id-fortiweb08-000000004117`` reference, a bare
    ``000000004117``, or an unpadded ``4117``. Anything else raises, because
    guessing at a malformed reference and searching for the wrong thing is worse
    than saying it is malformed.
    """
    s = (text or '').strip()
    if not s:
        raise ValueError('Enter an attack ID.')
    m = _REF_RE.match(s)
    if m:
        return LogReference(raw=s, msg_id=_normalise_msg_id(m.group('msg_id')),
                            device=m.group('device'), has_device=True)
    bare = s.strip()
    if bare.isdigit():
        return LogReference(raw=s, msg_id=_normalise_msg_id(bare))
    raise ValueError(
        'Unrecognised attack ID. Expected "id-<device>-<number>" as shown on the '
        'block page, or the bare numeric MSG ID.')


def _normalise_msg_id(digits: str) -> str:
    """Zero-pad to the width FortiWeb stores, so ``4117`` finds ``000000004117``."""
    d = digits.lstrip('0') or '0'
    return d.zfill(_MSG_ID_WIDTH) if len(d) < _MSG_ID_WIDTH else d


def _login(appliance) -> httpx.Client:
    base = f'https://{appliance.host}:{appliance.port}'
    verify = bool(getattr(appliance, 'verify_ssl', False))
    if verify:
        try:
            from . import trust_store
            verify = trust_store.verify_param()
        except Exception:  # noqa: BLE001 — a trust-store hiccup falls back to public roots
            verify = True
    # A cluster member is reached by its IP but presents the cluster's synced
    # certificate: compare the cluster's TLS certificate name (SA-0015).
    tls_name = (getattr(appliance, 'tls_name', None) or '').strip() if verify else ''
    transport = None
    if tls_name:
        from ..clients.base import TlsNameTransport
        transport = TlsNameTransport(tls_name, verify=verify)
    client = httpx.Client(verify=verify, transport=transport,
                          timeout=httpx.Timeout(30.0, connect=10.0),
                          follow_redirects=True)
    sink = job_progress.current()
    if sink is not None:
        sink.before_call(base)
    started = time.monotonic()
    try:
        resp = client.post(base + '/logincheck',
                           data={'username': appliance.username,
                                 'secretkey': appliance.password})
    except Exception as exc:  # noqa: BLE001
        client.close()
        if sink is not None:
            sink.after_call('POST', '/logincheck', None, started, error=exc)
        raise AttackLogError(f'Cannot reach {appliance.host}: {exc}') from exc
    if sink is not None:
        sink.after_call('POST', '/logincheck', resp.status_code, started)
    # A successful GUI login mints an APSCOOKIE_FWEB_* cookie. Checking the status
    # code alone is not enough: FortiWeb answers 200 with a redirect script for
    # BOTH success and failure, so the cookie is the only honest signal.
    if not any(k.startswith('APSCOOKIE_FWEB') for k in client.cookies.keys()):
        client.close()
        raise AttackLogError(
            f'GUI login rejected by {appliance.host} — check the stored admin '
            f'credentials (the REST token path is unaffected).')
    return client


def _session_for(appliance) -> httpx.Client:
    key = f'{appliance.id}:{appliance.host}:{appliance.port}'
    with _sessions_lock:
        sess = _sessions.get(key)
        if sess is not None and not sess.expired():
            return sess.client
        if sess is not None:
            try:
                sess.client.close()
            except Exception:  # noqa: BLE001
                pass
            _sessions.pop(key, None)
    client = _login(appliance)
    with _sessions_lock:
        _sessions[key] = _Session(client=client)
    return client


def invalidate(appliance) -> None:
    """Drop the cached GUI session (used after an auth failure mid-flight)."""
    key = f'{appliance.id}:{appliance.host}:{appliance.port}'
    with _sessions_lock:
        sess = _sessions.pop(key, None)
    if sess is not None:
        try:
            sess.client.close()
        except Exception:  # noqa: BLE001
            pass


def _make_filter(field_id: str, value: str) -> str:
    """The exact filter envelope the GUI sends.

    Recovered from ``Facets.makeFilters``; verified live — the shorthand
    ``{"id":…, "value":[…]}`` is accepted with HTTP 200 and silently matches
    NOTHING, which is precisely the failure this shape avoids.
    """
    return json.dumps([{'id': field_id,
                        'logic': {'is': {}, 'search': 'string'},
                        'value': [value]}])


def _query(appliance, log_filter: str, page: int = 1, kind: str = 'attack') -> dict[str, Any]:
    base = f'https://{appliance.host}:{appliance.port}'
    client = _session_for(appliance)
    params = {'log': kind[0] + 'log.log', 'page': page, 'filter_offset': 0, 'filter': log_filter}
    url = '/api/v2.0/log/logaccess.' + kind
    path = url + '?' + urlencode(params)
    sink = job_progress.current()

    def _get(c):
        # Reported to a bound sink (device job step / API call trace) like every REST call.
        if sink is not None:
            sink.before_call(base)
        started = time.monotonic()
        try:
            r = c.get(base + url, params=params)
        except Exception as exc:  # noqa: BLE001
            if sink is not None:
                sink.after_call('GET', path, None, started, error=exc)
            raise
        if sink is not None:
            sink.after_call('GET', path, r.status_code, started)
        return r

    try:
        resp = _get(client)
    except Exception as exc:  # noqa: BLE001
        invalidate(appliance)
        raise AttackLogError(f'{kind.capitalize()}-log query to {appliance.host} failed: {exc}') from exc

    if resp.status_code == 403 or 'logincheck' in resp.text[:400]:
        # Session died early; one retry with a fresh login, then give up loudly.
        invalidate(appliance)
        client = _session_for(appliance)
        resp = _get(client)

    if resp.status_code != 200:
        raise AttackLogUnavailable(
            f'{appliance.host} answered HTTP {resp.status_code} on the {kind}-log '
            f'endpoint. On 7.6.8 this path is internal to the GUI; a firmware '
            f'upgrade may have moved it.')
    try:
        body = resp.json()
    except Exception as exc:  # noqa: BLE001
        raise AttackLogUnavailable(
            f'{appliance.host} did not answer JSON on the {kind}-log endpoint '
            f'(got {len(resp.text)} bytes). The internal path has probably '
            f'changed.') from exc
    results = body.get('results', body)
    if not isinstance(results, dict) or 'payload' not in results:
        raise AttackLogUnavailable(
            f'{appliance.host} answered an unexpected {kind}-log shape '
            f'(keys: {sorted(results)[:8] if isinstance(results, dict) else type(results).__name__}).')
    if sink is not None:
        sink.add_step(f'{kind} log page {page}: {len(results.get("payload") or [])} rows')
    return results


def search_by_msg_id(appliance, msg_id: str) -> list[dict[str, Any]]:
    """Every attack-log row whose ``msg_id`` equals *msg_id*.

    An empty list means the device answered and matched nothing — a real,
    reportable answer. A broken integration or an unreachable box raises.
    """
    res = _query(appliance, _make_filter('msg_id', msg_id))
    return list(res.get('payload') or [])


def rows_since(appliance, since_epoch: int, max_pages: int = 5) -> list[dict[str, Any]]:
    """Every row newer than ``since_epoch`` (``rel_time`` is epoch seconds), newest first as
    the device pages them; stops at the first page that reaches older rows. Same contract as
    :func:`search_by_msg_id`: empty = the device answered and had nothing; broken = raises."""
    out: list[dict[str, Any]] = []
    for page in range(1, max_pages + 1):
        rows = list(_query(appliance, '[]', page).get('payload') or [])
        fresh = [r for r in rows if int(str(r.get('rel_time') or 0) or 0) >= since_epoch]
        out += fresh
        if len(rows) < _PAGE_SIZE or len(fresh) < len(rows):
            break
    return out


def traffic_rows(appliance, *, policy: str = '', after_id: int = 0, since_epoch: int = 0,
                 limit: int = 5000) -> tuple[list[dict[str, Any]], bool]:
    """Traffic-log rows, newest first, down to ``after_id`` / ``since_epoch``:
    ``(rows, cut)``; ``cut`` = the log held more than ``limit``. 100 rows are
    about 250 KB and 0.06 s on 8.0.8 (2026-12-30), so ``limit`` is the cost.
    New entries push rows to the next page while this reads: ``msg_id`` (one
    rising number per box) removes the ones seen twice.
    shortcut: reads the open log file only; after the box starts a new one the
    end of the old one is missed."""
    out: dict[int, dict[str, Any]] = {}
    flt = _make_filter('policy', policy) if policy else '[]'
    for page in range(1, limit // _PAGE_SIZE + 1):
        rows = list(_query(appliance, flt, page, 'traffic').get('payload') or [])
        for r in rows:
            mid = int(str(r.get('msg_id') or 0) or 0)
            if mid <= after_id or int(str(r.get('rel_time') or 0) or 0) < since_epoch:
                return list(out.values()), False
            out[mid] = r
        if len(rows) < _PAGE_SIZE:
            return list(out.values()), False
    return list(out.values()), True


def recent(appliance, limit: int = 20) -> list[dict[str, Any]]:
    """Newest attack-log rows, unfiltered — the 'what does this box see' fallback
    shown when a lookup misses, so an operator with a stale ID is not left staring
    at a blank page with no way to tell a wrong ID from a broken feed."""
    out: list[dict[str, Any]] = []
    while len(out) < limit:
        rows = list(_query(appliance, '[]', len(out) // _PAGE_SIZE + 1).get('payload') or [])
        out += rows
        if len(rows) < _PAGE_SIZE:
            break
    return out[:limit]


#: The result-table columns: what an operator triages on before opening anything.
#: One definition, used by BOTH the match table and the "recent entries" fallback
#: — two column lists would let the fallback drift into describing a different
#: thing than the table it stands in for.
TABLE_COLUMNS = [
    ('rel_time', 'Date/Time'),
    ('msg_id', 'MSG ID'),
    ('main_type', 'Attack Type'),
    ('sub_type', 'Sub Type'),
    ('policy', 'Policy'),
    # DERIVED, not a log field: the profile the policy binds is read off the
    # appliance and carried beside the rows (see ``WPP_FIELD``). It belongs in
    # this list anyway, because this list is what drives BOTH the match table
    # and the miss fallback — a column hard-coded into one of them is how the
    # two drift apart.
    ('wpp', 'Web Protection Profile'),
    ('src', 'Source IP'),
    ('dst', 'Destination IP'),
    ('action', 'Action'),
]

#: Fields worth showing first in the detail view; the row carries ~80 keys and an
#: undifferentiated dump of all of them is unreadable during an incident.
PRIMARY_FIELDS = [
    ('rel_time', 'Date/Time'), ('msg_id', 'MSG ID'), ('policy', 'Policy'),
    ('main_type', 'Main Type'), ('sub_type', 'Sub Type'), ('action', 'Action'),
    ('threat_level', 'Threat Level'), ('severity_level', 'Severity'),
    ('src', 'Source'), ('src_port', 'Source Port'), ('srccountry', 'Source Country'),
    ('dst', 'Destination'), ('dst_port', 'Destination Port'),
    ('http_host', 'HTTP Host'), ('http_url', 'URL'), ('http_method', 'Method'),
    ('http_agent', 'User Agent'), ('http_refer', 'Referer'),
    ('signature_id', 'Signature ID'), ('signature_subclass', 'Signature Subclass'),
    ('signature_cve_id', 'CVE ID'), ('owasp_top10', 'OWASP Top10'),
    ('server_pool_name', 'Server Pool'), ('backend_service', 'Backend Service'),
    ('monitor_status', 'Monitor Mode'), ('msg', 'Message'),
]


#: The column whose value is a timestamp. Named once so the formatter, the
#: table and the detail panel cannot disagree about which field that is.
TIME_FIELD = 'rel_time'

#: The column naming the Server Policy — the key the profile is looked up by.
POLICY_FIELD = 'policy'

#: The DERIVED column. Named once for the same reason as ``TIME_FIELD``: its
#: value does not come from ``row[key]`` like every other column, so the
#: template has to be told which one it is rather than hard-coding a second
#: copy of the name. Deliberately a key no attack-log entry carries — the
#: profile is read from the appliance, never from anything a caller sent.
WPP_FIELD = 'wpp'

#: How a localized attack-log timestamp is written. Seconds are kept: triage
#: correlates a block against an access-log line, and two entries one second
#: apart are routinely a different request.
TIME_FORMAT = '%Y-%m-%d %H:%M:%S %Z'


def local_time(row: dict[str, Any], fmt: str = TIME_FORMAT) -> str:
    """The entry's timestamp, in the timezone chosen in Settings.

    ``rel_time`` arrives as **Unix epoch seconds in a string** (e.g.
    ``"1786181039"``) — rendered raw it is not a date at all, which is what the
    result table used to show. The device also sends ``date``/``time``, but in
    the APPLIANCE's timezone (``timezone`` carries a label such as
    ``(GMT-8:00)Pacific Time(US&Canada)``), so those two fields disagree with
    every other timestamp in SATOM and with the operator's own clock.

    The epoch is therefore the only unambiguous field, and it is converted
    through :func:`settings_store.to_local` — the one conversion path the
    ``localtime`` filter and every server-side formatter already share, reading
    ``general.timezone`` from ``app_settings``. A value that is not an epoch is
    returned untouched: showing the raw field beats inventing a date for it.
    """
    raw = (row or {}).get(TIME_FIELD)
    if raw in (None, '', 'N/A'):
        return ''
    try:
        epoch = int(str(raw).strip())
    except (TypeError, ValueError):
        return str(raw)
    from datetime import datetime, timezone as _tz
    from .settings_store import to_local
    try:
        return to_local(datetime.fromtimestamp(epoch, tz=_tz.utc), fmt)
    except (OverflowError, OSError, ValueError):
        # A device answering milliseconds or nanoseconds lands here — an epoch
        # in seconds is 10 digits until 2286, and anything longer is out of
        # range for datetime. An explicit digit-count guard ahead of this would
        # be dead code: it can only reject values this clause already rejects.
        return str(raw)
