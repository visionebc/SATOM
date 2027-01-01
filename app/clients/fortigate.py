"""FortiGate (FortiOS) REST client.

Transport: ``https://<host>:<port>/api/v2/{cmdb,monitor}/...`` with a REST API
administrator token sent as ``Authorization: Bearer``. The token travels in the
appliance's encrypted ``password`` column (same envelope as the FortiAuthenticator
API key); ``username`` is informational only (the api-user name).

What FortiOS does that shapes this module (measured on fgt02, FortiOS 8.0.1
build0245, 2026-10-07):

* Every answer — success or error — carries ``version``/``build``/``serial``,
  so the build of the box is known from any call, not just the status one.
* An unknown cmdb path answers **400** (``status: error``), not 200 with the
  parent's rows the way FortiWeb does. A 200 here really means "served".
* An UNLICENSED VM answers 401 to everything except ``license/status``. The
  error text says so, because "wrong token" and "no licence" look identical.
* A read-only ``accprofile`` reads cmdb and monitor per table, but the global
  schema index (``/api/v2/cmdb/?action=schema`` with no table) is 403.

Every read returns ``(payload, error)``; a refusal is never an empty result.
"""
from __future__ import annotations

from .base import BaseClient, DeviceAuthError, response_summary


class FortiGateError(RuntimeError):
    """A device-level refusal (HTTP error, unparseable body)."""


def cmdb_url(path: str) -> str:
    """``firewall.service/custom`` → ``/api/v2/cmdb/firewall.service/custom``."""
    return '/api/v2/cmdb/' + path.strip('/')


class FortiGateClient(BaseClient):
    def __init__(self, appliance, timeout: float = 30.0):
        from ..services.jobs import assert_may_reach
        assert_may_reach(appliance)       # device scope of the job's user
        self.appliance = appliance        # the row a day without changes is checked against
        super().__init__(appliance.host, appliance.port or 443,
                         appliance.verify_ssl, timeout,
                         tls_name=getattr(appliance, "tls_name", None))
        self._token = appliance.password or ''
        self._vdom = (getattr(appliance, 'vdom', None) or '').strip()

    # -- transport ------------------------------------------------------------

    def _headers(self) -> dict:
        return {'Authorization': f'Bearer {self._token}',
                'Accept': 'application/json'}

    def _call(self, method: str, path: str, params=None, json_body=None):
        """(payload, error) for one request. ``payload`` is the whole JSON
        envelope (``results`` plus version/build/serial)."""
        q = dict(params or {})
        if self._vdom and 'vdom' not in q:
            q['vdom'] = self._vdom
        kw = {'headers': self._headers(), 'params': q or None}
        if json_body is not None:
            kw['json'] = json_body
            kw['headers'] = {**kw['headers'], 'Content-Type': 'application/json'}
        try:
            resp = self._request(method, path, **kw)
        except Exception as exc:  # noqa: BLE001 — transport
            return None, f'{type(exc).__name__}: {exc}'
        if resp.status_code == 401:
            return None, ('401 unauthorized — the API token was refused, or '
                          'the FortiGate-VM has no valid licence (an '
                          'unlicensed VM answers 401 to every REST call '
                          'except license/status). '
                          + response_summary(resp))
        if resp.status_code == 403:
            return None, ('403 forbidden — the token authenticated but its '
                          'admin profile does not grant this resource, or '
                          'the source address is not a trusted host.')
        if resp.status_code == 404:
            # One OBJECT of a table (``/api/v2/cmdb/<a.b>/<c>/<mkey>``) that is
            # not there is not the firmware's fault: saying "this firmware has
            # no such resource" after a DELETE would send the operator looking
            # for an upgrade problem. (Measured on fgt02 2026-10-11.)
            if path.startswith('/api/v2/cmdb/') and path[13:].strip('/').count('/') >= 2:
                return None, f'404 — no such object on the device: {path}'
            return None, f'404 — no such resource on this firmware: {path}'
        if resp.status_code >= 400:
            return None, f'HTTP {resp.status_code}: {response_summary(resp)}'
        try:
            return resp.json(), None
        except Exception:  # noqa: BLE001 — non-JSON body
            return None, f'unparseable response body: {response_summary(resp)}'

    # -- reads ----------------------------------------------------------------

    def cmdb(self, path: str, **params):
        """(results, error) for one cmdb path. ``results`` is a list for a
        table and a dict for a single-instance setting, exactly as served."""
        payload, err = self._call('GET', cmdb_url(path), params)
        if err:
            return None, err
        if not isinstance(payload, dict) or 'results' not in payload:
            return None, 'response has no "results" member'
        return payload.get('results'), None

    def sys_status(self) -> dict:
        """``GET /api/v2/monitor/system/status`` flattened: version, build,
        serial plus the model/hostname block."""
        payload, err = self._call('GET', '/api/v2/monitor/system/status')
        if err:
            if err.startswith('401'):
                raise DeviceAuthError(err)
            raise FortiGateError(err)
        out = dict(payload.get('results') or {}) if isinstance(payload, dict) else {}
        for k in ('version', 'build', 'serial'):
            if isinstance(payload, dict) and k in payload:
                out[k] = payload[k]
        return out

    def status_check(self):
        return self.sys_status()

    #: Box CPU / memory / disk / session counters. Documented FortiOS monitor
    #: endpoint (present since FortiOS 5.6); NOT yet measured on fgt02, so the
    #: shape is parsed defensively by ``deep_monitor.parse_fgt_resource_usage``.
    RESOURCE_USAGE_PATH = '/api/v2/monitor/system/resource/usage'

    def resource_usage(self):
        """(results, error) of ``GET /api/v2/monitor/system/resource/usage``.

        ``results`` is the dict keyed by resource (``cpu``, ``mem``, ``disk``,
        ``session`` ...), each a one-element list whose ``current`` is the
        reading now. A read, never an action: the monitor tree's actions are
        POSTs and this client sends none of them."""
        payload, err = self._call('GET', self.RESOURCE_USAGE_PATH)
        if err:
            return None, err
        if not isinstance(payload, dict) or not isinstance(payload.get('results'), dict):
            return None, 'response has no "results" object'
        return payload['results'], None

    def ha_status(self) -> dict:
        """The HA settings of this unit plus its live peers and checksums.

        ``mode`` is ``standalone`` / ``a-p`` / ``a-a``; on a standalone unit
        FortiOS answers empty peer and checksum lists (fgt02 8.0.3,
        2026-12-29). ``{}`` = could not read, never "standalone"."""
        cfg, err = self.cmdb('system/ha')
        if err or not isinstance(cfg, dict):
            return {}
        out = {'mode': str(cfg.get('mode') or ''), 'group-name': cfg.get('group-name') or '',
               'group-id': cfg.get('group-id'), 'priority': cfg.get('priority'),
               'override': cfg.get('override'), 'monitor': cfg.get('monitor') or [],
               'peers': [], 'checksums': [], 'errors': []}
        if out['mode'] in ('', 'standalone'):
            return out
        for key, name in (('peers', 'ha-peer'), ('statistics', 'ha-statistics'),
                          ('checksums', 'ha-checksums')):
            rows, err = self.monitor('system/' + name)
            if err:
                out['errors'].append('%s: %s' % (name, err))
            out[key] = rows if isinstance(rows, list) else []
        return out

    def monitor(self, path: str, **params):
        """(results, error) of one ``GET /api/v2/monitor/<path>`` read."""
        payload, err = self._call('GET', '/api/v2/monitor/' + path.strip('/'), params)
        if err:
            return None, err
        if not isinstance(payload, dict) or 'results' not in payload:
            return None, 'response has no "results" member'
        return payload.get('results'), None

    def policy_counters(self):
        """(rows, error): what each firewall policy carried since its counters
        were cleared -- ``policyid`` (0 = implicit deny), ``bytes``,
        ``packets``, ``hit_count``, ``active_sessions``, ``last_used``..."""
        rows, err = self.monitor('firewall/policy')
        return ([] if err else [r for r in rows or [] if isinstance(r, dict)]), err

    def interface_counters(self):
        """({name: row}, error): link, speed and byte counters per interface."""
        rows, err = self.monitor('system/interface', include_vlan='true')
        if err:
            return {}, err
        return (rows if isinstance(rows, dict) else {}), None

    def certificates(self):
        """(rows, error): every certificate on the unit, CAs included."""
        rows, err = self.monitor('system/available-certificates', scope='global')
        return ([] if err else [r for r in rows or [] if isinstance(r, dict)]), err

    # -- device actions -------------------------------------------------------
    # Each one is a named method with a fixed path: ``write`` and ``api_call``
    # keep refusing the monitor tree. Measured on fgt02 8.0.3, 2026-12-29.

    def admin_profile(self) -> str:
        """The access profile of the API administrator ('' = unknown). Only
        ``super_admin`` gets a backup with its secrets and may restore one."""
        res, err = self.monitor('web-ui/state')
        admin = (res or {}).get('admin') if isinstance(res, dict) else None
        profile = (admin or {}).get('profile') if isinstance(admin, dict) else None
        return str((profile or {}).get('name') or '') if isinstance(profile, dict) else ''

    def _action(self, path: str, body: dict, timeout: float):
        resp = self._request('POST', '/api/v2/monitor/' + path, headers=self._headers(),
                             json=body, timeout=timeout)
        try:
            results = resp.json().get('results')
        except Exception:  # noqa: BLE001 — a file, or no body
            results = None
        return resp, (results if isinstance(results, dict) else {})

    def config_backup(self, password: str) -> bytes:
        """The whole configuration, encrypted with ``password`` (``#FGBK``)."""
        resp, res = self._action('system/config/backup', {
            'destination': 'file', 'scope': 'global', 'password': password}, 180.0)
        if resp.status_code != 200 or not (resp.content or b'').startswith(b'#FGBK'):
            raise FortiGateError('the device returned no backup (HTTP %s%s)' % (
                resp.status_code, ': ' + str(res.get('error')) if res.get('error') else ''))
        return resp.content

    def config_restore(self, data: bytes, password: str = '') -> tuple:
        """Restore a configuration: ``(accepted, the device's answer)``. The
        unit reboots. A 200 alone proves nothing: a refused file is a 200 too."""
        import base64
        body = {'source': 'upload', 'scope': 'global',
                'file_content': base64.b64encode(data).decode()}
        if password:
            body['password'] = password
        resp, res = self._action('system/config/restore', body, 300.0)
        if resp.status_code == 403:
            return False, ('the device refused the restore (HTTP 403): the API administrator '
                           'needs the super_admin profile')
        if resp.status_code == 200 and res.get('restore_started') and not res.get('error'):
            return True, 'the device accepted the configuration and is rebooting to apply it'
        return False, 'the device refused the file (HTTP %s, %s); nothing was applied' % (
            resp.status_code, res.get('error') or 'no reason given')

    def reboot(self, reason: str = '') -> tuple:
        """``(accepted, the device's answer)``."""
        resp, res = self._action('system/os/reboot', {'event_log_message': reason}, 60.0)
        return resp.status_code == 200 and not res.get('error'), 'HTTP %s' % resp.status_code

    def firmware_upload(self, data: bytes, timeout: float = 1800.0) -> tuple:
        """Send one image: ``(accepted, the device's answer)``. An image that
        is not for this model answers HTTP 500 and changes nothing."""
        import base64
        resp, res = self._action('system/firmware/upgrade', {
            'source': 'upload', 'file_content': base64.b64encode(data).decode()}, timeout)
        why = res.get('message') or res.get('error') or response_summary(resp)
        ok = resp.status_code == 200 and not res.get('error') and res.get('status') != 'error'
        return ok, 'HTTP %s%s' % (resp.status_code, '' if ok else ': %s' % why)

    #: The verbs :meth:`write` sends, and only to a cmdb path.
    WRITE_METHODS = ('PUT', 'POST', 'DELETE')

    def write(self, method: str, path: str, data=None, **params):
        """(payload, error) of ONE cmdb write (``PUT`` / ``POST`` / ``DELETE``
        on ``/api/v2/cmdb/...``) -- the FortiGate GUI pages' save
        (``services.gui_products``), which dry-runs, audits and re-reads
        around it. Any other verb or path is refused here, not sent: the
        monitor tree holds device ACTIONS (reboot, restore), never config.
        FortiOS answers a refused write with an HTTP error carrying
        ``cli_error`` / ``error``; it surfaces as ``error``."""
        method = (method or '').upper()
        if method not in self.WRITE_METHODS:
            return None, 'refused: %s is not a cmdb write verb' % method
        if not str(path or '').startswith('/api/v2/cmdb/'):
            return None, 'refused: only /api/v2/cmdb/ paths are written'
        return self._call(method, path, params, json_body=data)

    #: Source-address quarantine. The one device ACTION this client sends:
    #: FortiOS drops the address on its own and lifts it at the expiry, with no
    #: configuration change. Measured on fgt02 (8.0.3 build 253), 2026-12-22.
    BANNED_PATH = '/api/v2/monitor/user/banned'

    def banned(self):
        """({address: expiry epoch, or None for a permanent ban}, error)."""
        payload, err = self._call('GET', self.BANNED_PATH)
        if err:
            return None, err
        rows = payload.get('results') if isinstance(payload, dict) else None
        if not isinstance(rows, list):
            return None, 'response has no "results" list'
        return {r.get('ip_address'): r.get('expires') for r in rows}, None

    def ban_ip(self, ip: str, seconds: int) -> str | None:
        """Quarantine one address; the error, or None. REPLACES the expiry of an
        existing ban, also of a permanent one: read :meth:`banned` first."""
        if int(seconds) < 1:
            return 'refused: a ban of 0 seconds is a permanent one on FortiOS'
        return self._call('POST', self.BANNED_PATH + '/add_users',
                          json_body={'ip_addresses': [ip], 'expiry': int(seconds)})[1]

    def unban_ip(self, ip: str) -> str | None:
        return self._call('POST', self.BANNED_PATH + '/clear_users',
                          json_body={'ip_addresses': [ip]})[1]

    def api_call(self, method: str, path: str, data=None, **params):
        """Raw explorer entry point. GET only in the base ADOM — a write verb
        is refused here, not sent."""
        if method.upper() != 'GET':
            return None, 'FortiGate base ADOM is read-only: only GET is sent.'
        return self._call('GET', path, params)
