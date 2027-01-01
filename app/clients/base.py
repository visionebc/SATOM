import contextlib
import html
import http.cookiejar
import os
import re
import threading
import time

import httpx

from ..services import device_match, job_progress

# Cap on the TCP/TLS connect leg. A request's total budget stays `timeout`,
# but connecting to a dead/absent box must fail FAST: without this cap every
# request to an unplugged appliance burns the full budget, and a long sync
# (hundreds of requests) "flies" for hours instead of erroring in seconds.
_MAX_CONNECT_S = 10.0

# Per-appliance concurrency gate. A FortiWeb-VM's management plane tolerates
# only a handful of parallel REST calls before it slows or refuses; with many
# gunicorn threads + the scheduler sidecar all talking to the same box, the
# device (not the manager) is the bottleneck. Cap concurrent in-flight requests
# PER HOST, per process (workers multiply this, so keep it small).
_HOST_CONCURRENCY = max(1, int(os.environ.get("FORTINET_HOST_CONCURRENCY", "4")))
_host_sems: dict = {}
_host_sems_lock = threading.Lock()

# Longest a response BODY may take once its headers arrived. httpx's read
# timeout only bounds the silence BETWEEN two chunks, so a device trickling its
# answer held the request -- and a write job's device lock -- with no end.
try:
    _BODY_MAX_S = max(1.0, float(os.environ.get("SATOM_DEVICE_BODY_MAX_S") or 300))
except ValueError:
    _BODY_MAX_S = 300.0


class _BodyDeadline(httpx.SyncByteStream):
    def __init__(self, inner, deadline: float):
        self._inner, self._deadline = inner, deadline

    def __iter__(self):
        for chunk in self._inner:
            if time.monotonic() > self._deadline:
                raise httpx.ReadTimeout("no complete answer within %d s" % _BODY_MAX_S)
            yield chunk

    def close(self):
        self._inner.close()


def _arm_body_deadline(resp: httpx.Response) -> None:
    # httpx runs response hooks after the headers and before the body is read.
    resp.stream = _BodyDeadline(resp.stream, time.monotonic() + _BODY_MAX_S)


_HOOKS = {"response": [_arm_body_deadline]}


class DeviceAuthError(Exception):
    """The appliance answered HTTP 401: it refused the credentials.

    Its own type because the right reaction is the opposite of every other
    failure: retrying does not help, and on FortiWeb each further attempt is a
    failed admin login. ``admin-lockout-threshold`` (3 by default) of those
    lock the account — for SATOM and for the humans using the GUI — and a
    locked account answers 401 to everything, valid password included. Loops
    that catch per-item errors must let this one through."""


def response_summary(resp, limit: int = 160) -> str:
    """One readable line for a device answer that is not the JSON we asked for.

    The first bytes of an HTML error page are its doctype, so cutting the raw
    body (what callers used to do) kept exactly the part that says nothing:
    a customer's sweep reported 295 times ``<!DOCTYPE HTML PUBLIC "-//W3C//DTD
    HTML 4.01//EN" ... <title>401 Unaut``. An HTML page is reduced to its
    ``<title>`` (or its text), and the ``WWW-Authenticate`` header — the only
    explanation some firmware gives with an empty 401 — is appended."""
    text = (getattr(resp, "text", "") or "").strip()
    if "<" in text and ">" in text:
        m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        text = m.group(1) if m else re.sub(r"<[^>]+>", " ", text)
        text = html.unescape(text)
    text = " ".join(text.split())
    headers = getattr(resp, "headers", None) or {}
    challenge = headers.get("www-authenticate") if hasattr(headers, "get") else None
    if challenge:
        text = (text + " · " if text else "") + "WWW-Authenticate: " + challenge
    return text[:limit]


def _host_semaphore(host_key: str) -> threading.BoundedSemaphore:
    with _host_sems_lock:
        sem = _host_sems.get(host_key)
        if sem is None:
            sem = _host_sems[host_key] = threading.BoundedSemaphore(_HOST_CONCURRENCY)
        return sem


class BaseClient:
    def __init__(self, host: str, port: int = 443, verify_ssl: bool = True, timeout: float = 30.0,
                 tls_name: str | None = None):
        self.base_url = f"https://{host}:{port}"
        self._verify = verify_ssl
        # Name the certificate is checked against (and sent as SNI) instead
        # of ``host`` -- Appliance.tls_name, SA-0015. Only meaningful with
        # verification on; the chain is validated exactly the same.
        self._tls_name = (tls_name or "").strip() or None
        self._timeout = httpx.Timeout(timeout, connect=min(_MAX_CONNECT_S, timeout))
        self._sem = _host_semaphore(f"{host}:{port}")
        self._shared = None

    @contextlib.contextmanager
    def keep_alive(self):
        """Reuse ONE connection pool for every request made inside the block.

        Outside it, every request opens its own TCP + TLS session (measured
        against fac01 on the LAN: 12 ms a request, against 1 ms on a reused
        connection; behind a customer's NAT the difference is larger). A sweep
        makes hundreds of reads, so the long jobs that make them (rediscovery)
        open this block; nothing else changes behaviour.

        The pool takes no cookies: a fresh client per request never sent one
        back, and a session cookie replayed across reads would be a behaviour
        change nobody measured. Thread-safe — the sweep's workers share it, and
        the per-host semaphore still caps how many requests are in flight.
        Nested blocks reuse the outer pool."""
        if self._shared is not None:
            yield self
            return
        jar = http.cookiejar.CookieJar(
            policy=http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
        self._shared = httpx.Client(
            verify=self._verify_target(), timeout=self._timeout, cookies=jar,
            event_hooks=_HOOKS,
            limits=httpx.Limits(max_connections=_HOST_CONCURRENCY,
                                max_keepalive_connections=_HOST_CONCURRENCY))
        try:
            yield self
        finally:
            shared, self._shared = self._shared, None
            shared.close()

    def _verify_target(self):
        """What to hand httpx as ``verify=`` for this appliance.

        ``verify_ssl=False`` stays exactly that — the operator turned checking
        off and this is not the place to overrule them. ``verify_ssl=True``
        means "validate", and until 2026-08-05 that validated against the
        PUBLIC root store only, which no privately-signed appliance can ever
        satisfy. That is why every device in this fleet ended up with
        verification disabled. It now validates against the fleet trust store:
        the public roots PLUS the CAs the operator imported
        (services/trust_store), so a company-signed device can be verified
        without disabling TLS checking for the whole fleet.

        A trust store that cannot be read falls back to the public roots —
        never to ``False``. Silently dropping verification because a query
        failed is the one outcome nobody would notice."""
        if not self._verify:
            return False
        try:
            from ..services import trust_store
            return trust_store.verify_param()
        except Exception:  # noqa: BLE001
            return True

    #: Writes an edit lease applies to (services.lock_service): they change or
    #: remove what an operator may have open. A POST adds; it overwrites nothing.
    LEASED_METHODS = frozenset({"PUT", "PATCH", "DELETE"})

    def _lease_targets(self, method: str, path: str, params=None) -> list:
        """``[(collection, name), …]`` an edit lease would cover for this
        write. None here: a product whose editors take leases says how its
        paths name an object (FortiWeb, FortiADC)."""
        return []

    def _lease_refused(self, method: str, path: str, params=None):
        """A ready HTTP 409 when this write falls under an edit lease someone
        else holds (``lock_service.write_refusal``), else None. Nothing reaches
        the device; the refusal is audited and is a step of the job it ran in,
        so a Mass Deploy, a Process or a scheduled action says why it stopped
        instead of overwriting an operator's open edit."""
        if str(method).upper() not in self.LEASED_METHODS:
            return None
        try:
            targets = self._lease_targets(method, path, params)
        except Exception:  # noqa: BLE001 — an unparsable path is not a lease
            targets = []
        if not targets:
            return None
        from ..services import lock_service
        aid = getattr(getattr(self, "appliance", None), "id", None)
        why = next((w for w in (lock_service.write_refusal(aid, c, n) for c, n in targets)
                    if w), "")
        if not why:
            return None
        url = self.base_url.rstrip('/') + '/' + path.lstrip('/')
        try:
            from ..services.audit import log_action
            log_action("config.write.edit_locked", target=(path or "").split("?")[0],
                       appliance_id=aid, detail="%s %s" % (str(method).upper(), why))
        except Exception:  # noqa: BLE001 — outside an app: the answer still says it
            pass
        sink = job_progress.current()
        if sink is not None:
            sink.after_call(method, path, 409, time.monotonic())
        return httpx.Response(
            409, request=httpx.Request(str(method).upper(), url),
            json={"results": {"errcode": "edit-lock", "message": why},
                  "error": why})

    def _freeze_refused(self, method: str, path: str, body=None):
        """A ready HTTP 409 when this write falls on a day without changes
        (``services/change_freeze``), else None."""
        from ..services import change_freeze
        resp = change_freeze.refused_response(self, method, path, body)
        sink = job_progress.current() if resp is not None else None
        if sink is not None:
            sink.after_call(method, path, 409, time.monotonic())
        return resp

    def _request(self, method: str, path: str, **kwargs):
        refused = (self._lease_refused(method, path, kwargs.get("params"))
                   or self._freeze_refused(method, path, kwargs.get("json")))
        if refused is not None:
            return refused
        url = self.base_url.rstrip('/') + '/' + path.lstrip('/')
        shared = self._shared
        verify = self._verify_target() if shared is None else None
        if self._tls_name and self._verify:
            ext = dict(kwargs.get("extensions") or {})
            ext.setdefault("sni_hostname", self._tls_name)
            kwargs["extensions"] = ext
        # Inside a device job (services/device_jobs) every call is one visible
        # step, and the first write call takes the device's queue lock. The
        # hook runs BEFORE the semaphore so a queued job holds no slot.
        sink = job_progress.current()
        if sink is not None:
            sink.before_call(self.base_url)
        started = time.monotonic()
        # last, with the device's queue lock already held: nobody else in SATOM
        # writes to it between this comparison and the write
        refused = device_match.refused_response(self, method, path, kwargs.get("json"),
                                                kwargs.get("params"))
        if refused is not None:
            if sink is not None:
                sink.after_call(method, path, 409, started)
            return refused
        try:
            with self._sem:
                if shared is not None:
                    resp = shared.request(method, url, **kwargs)
                else:
                    with httpx.Client(verify=verify, timeout=self._timeout,
                                      event_hooks=_HOOKS) as client:
                        resp = client.request(method, url, **kwargs)
        except Exception as exc:
            if sink is not None:
                sink.after_call(method, path, None, started, error=exc)
            raise
        if sink is not None:
            sink.after_call(method, path, resp.status_code, started)
        if resp.status_code < 400:
            device_match.follow(self, method, path, kwargs.get("json"), kwargs.get("params"),
                                made=resp.headers.get("location") or "")
        return resp


class TlsNameTransport(httpx.HTTPTransport):
    """An httpx transport that checks the device certificate against
    ``tls_name`` (and sends it as SNI) on every request, for the clients built
    outside :class:`BaseClient`. SA-0015: an HA pair syncs ONE certificate that
    names the cluster, not each member's address, so a member reached by its IP
    fails "IP address mismatch" unless the name compared is the cluster's
    (``Appliance.tls_name``). The chain is still verified with ``verify``;
    build it only when verification is on."""

    def __init__(self, tls_name: str, **kwargs):
        super().__init__(**kwargs)
        self._tls_name = (tls_name or "").strip() or None

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if self._tls_name:
            request.extensions.setdefault("sni_hostname", self._tls_name)
        return super().handle_request(request)
