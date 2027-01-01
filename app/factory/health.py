"""The health probes: liveness, primary, backups, reconciler and certificate renewals."""
from __future__ import annotations

from ..extensions import db


def register(app) -> None:
    # -- health probes ---------------------------------------------------
    # Status-only callers (the self-update runner, installers, satom CLI, an
    # LB) need nothing but the status code, and every probe below answers
    # without a session. The DETAIL (revision, host stats, DB summary, cert
    # and journal contents, bundle names) is only for the peer node, which
    # always calls through node_security.peer_get and therefore carries the
    # HMAC request signature (X-SATOM-Node-Ts/-Sig). Anyone else -- including a node with no
    # identity key configured (verify_request() is None: there is no peer to
    # serve) -- gets the status alone.
    def _peer_authenticated():
        try:
            from flask import request as _rq
            from ..services import node_security as _nsec
            return _nsec.verify_request(_rq)
        except Exception:  # noqa: BLE001
            return None

    def _peer_only():
        from flask import jsonify
        return jsonify({'ok': False, 'error': 'peer authentication required'}), 403

    def _host_limits():
        # The node's effective host thresholds (Settings > Thresholds, with
        # the shipped defaults for anything unset): numbers only, so the
        # unauthenticated probe can carry them. The operator CLI reads them
        # here instead of keeping its own copy -- `satom get system health`
        # warned the disk at a fixed 80/90 while the console graded 80/92.
        try:
            from ..services import host_health as _hh
            return {k: float(v) for k, v in _hh.limits().items() if v is not None}
        except Exception:  # noqa: BLE001 - a limit is never worth a 500 here
            return None

    @app.route('/healthz')
    def healthz():
        from flask import jsonify
        peer_auth = _peer_authenticated()
        if peer_auth is not True:
            # preflight reads peer_authenticated from here; keep it.
            return jsonify({'ok': True, 'peer_authenticated': peer_auth,
                            'limits': _host_limits()}), 200
        rev = {}
        try:
            from ..services import self_update as _su
            rev = _su.current_revision()
        except Exception:
            pass
        db_state = None
        try:
            from ..services import cluster as _cluster
            db_state = _cluster.db_summary()
        except Exception:
            pass
        host = None
        try:
            from ..services import system_health as _sh
            host = _sh.host_stats()
        except Exception:
            pass
        return jsonify({'ok': True, 'revision': rev.get('short'),
                        'sha': rev.get('sha'), 'branch': rev.get('branch'),
                        'db': db_state, 'host': host, 'limits': _host_limits(),
                        'peer_authenticated': peer_auth}), 200

    # -- primary-aware probe (for a load balancer health check) -----------
    # Returns 200 ONLY when the local Postgres is the PRIMARY. A standby
    # answers 503 so the LB keeps it out of rotation; after promotion
    # (pg_is_in_recovery() -> false) it flips to 200 and the LB routes to it.
    # The DB error text (host, user, database) is shown to the peer only.
    @app.route('/healthz/primary')
    def healthz_primary():
        from flask import jsonify
        from sqlalchemy import text
        from ..services.ha_perf import standby_sql
        try:
            in_recovery = db.session.execute(text(standby_sql())).scalar()
        except Exception as exc:
            db.session.rollback()
            body = {'ok': False, 'role': 'unknown'}
            if _peer_authenticated() is True:
                body['error'] = str(exc)
            return jsonify(body), 503
        if in_recovery:
            return jsonify({'ok': False, 'role': 'standby'}), 503
        return jsonify({'ok': True, 'role': 'primary'}), 200

    # -- off-box backup inventory probe (peer only) -----------------------
    # The PEER's System Backup page calls this to render a side-by-side
    # local-vs-backup-server comparison without any SSH between nodes.
    # Exposes only bundle names/sizes/dates + vault entry count — no content.
    # This node's own page reads system_backup.local_inventory() directly.
    @app.route('/healthz/backups')
    def healthz_backups():
        from flask import jsonify
        if _peer_authenticated() is not True:
            return _peer_only()
        try:
            from ..services import system_backup as _sb
            inv = _sb.local_inventory()
            return jsonify({'ok': True, 'bundles': inv['bundles'],
                            'vault': inv['vault']}), 200
        except Exception as exc:
            return jsonify({'ok': False, 'error': str(exc)}), 500

    # -- reconciler probe (same pattern as /healthz/backups) --------------
    # THIS node's own reconciler tick, so the PRIMARY can say whether the
    # standby is fetching from it -- the standby's Postgres is read-only and
    # its data/ is overwritten by the datasync, so asking it is the only way
    # to learn its real state. Publishes reconciler.PUBLIC_FIELDS plus short
    # shas and a redacted one-line error, to the authenticated peer only.
    @app.route('/healthz/reconciler')
    def healthz_reconciler():
        from flask import jsonify
        if _peer_authenticated() is not True:
            return _peer_only()
        try:
            from ..services import reconciler as _rec
            return jsonify({'ok': True, 'reconciler': _rec.public_status()}), 200
        except Exception as exc:  # noqa: BLE001
            return jsonify({'ok': False, 'error': type(exc).__name__}), 500

    # -- renewal-journal probe (same pattern as /healthz/backups) ---------
    # The PEER's Renewals page calls this so one page shows BOTH nodes without
    # any SSH between them. The journal is node-local on purpose: a standby's
    # Postgres is read-only and data/ is wiped by the rsync --delete datasync,
    # so the node that fails to renew could not otherwise record that failure.
    # This node's own column is read locally (cert_renew_log.local_view).
    @app.route('/healthz/cert-renewals')
    def healthz_cert_renewals():
        from flask import jsonify, request as _rq
        if _peer_authenticated() is not True:
            return _peer_only()
        try:
            from ..services import cert_renew_log as _jrn
            from ..services import cert_service as _cs
            limit = min(int(_rq.args.get('limit', 100) or 100), 400)
            cert = {}
            try:
                cur = _cs.current()
                cert = {k: cur.get(k) for k in
                        ('source', 'days_left', 'not_after', 'subject', 'hostname',
                         'installed_at', 'can_issue_internal')}
                cert['renew_mode'] = _cs.renew_mode()
            except Exception as exc:  # noqa: BLE001
                cert = {'error': str(exc)}
            return jsonify({'ok': True, 'cert': cert,
                            'summary': _jrn.summary(),
                            'runs': _jrn.history(limit=limit)}), 200
        except Exception as exc:  # noqa: BLE001
            return jsonify({'ok': False, 'error': str(exc)}), 500
