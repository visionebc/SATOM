"""The ``flask`` commands of SATOM."""
from __future__ import annotations

import click


def register(app) -> None:
    # -- CLI commands -----------------------------------------------------
    @app.cli.command('cert-renew')
    def cert_renew_cmd():
        """Auto-renew the node's CA-issued service cert if within threshold.
        Invoked by the satom-cert-renew.timer. No-op for imported/bootstrap certs."""
        from ..services import cert_service as _cs
        from ..services import cert_renew_log as _jrn
        try:
            res = _cs.renew_if_needed(by='timer')
            print('cert-renew:', res)
        except Exception as exc:  # noqa: BLE001
            # renew_if_needed journals its own failures; this catches anything
            # that blew up BEFORE it could (import error, unreadable pki/, ...)
            # so the Renewals page never shows a silent gap for a night.
            _jrn.record(_jrn.CH_TIMER, _jrn.OK_ERROR, 'nightly cert-renew aborted',
                        error='%s: %s' % (type(exc).__name__, exc), by='timer')
            print('cert-renew error:', exc)
        # Imported certs (e.g. the fleet wildcard) don't re-mint here; if the
        # operator chose the 'autopull' renewal mode, fetch+install the renewed
        # cert from the configured source in the SAME nightly pass.
        try:
            if _cs.renew_mode() == 'autopull':
                print('cert-autopull:', _cs.autopull(by='timer'))
        except Exception as exc:  # noqa: BLE001
            _jrn.record(_jrn.CH_TIMER, _jrn.OK_ERROR, 'nightly cert-autopull aborted',
                        error='%s: %s' % (type(exc).__name__, exc), by='timer')
            print('cert-autopull error:', exc)

        # [SATOM-SHARED-CERT] The served cert is the one PKI artefact both
        # nodes legitimately share: a fleet wildcard covers every node name, is
        # renewed OFF these nodes, and until now was copied to each one by
        # hand. Hand-copying is why the pair drifts -- and the wildcard on this
        # estate expires without any automatic path to replace it.
        #
        # Publish then install, in that order and on EVERY node: publish puts
        # this node's served cert into data/pki-shared/ (which the datasync
        # carries), install picks up a cert a peer published. Running both
        # everywhere is self-correcting rather than role-gated -- the standby
        # pulls data/ from the primary with --delete, so the primary's copy is
        # authoritative within one sync interval no matter who wrote last.
        #
        # Both calls are gated inside cert_service on source == "imported" and
        # on the cert actually covering this node's served names. A CA-ISSUED
        # cert is per-node by construction (its SAN is this node's hostname),
        # and sharing one would hand every node a certificate that names
        # somebody else -- the same class of bug as sharing the node leaf.
        try:
            pub = _cs.publish_shared_cert()
            if pub.get('published'):
                print('cert-share publish:', pub.get('reason', 'ok'))
            ins = _cs.install_shared_cert()
            if ins.get('installed'):
                print('cert-share install:', ins.get('reason', 'ok'))
        except Exception as exc:  # noqa: BLE001
            # Never let cert sharing break the nightly pass that renews the
            # node's OWN certificate -- that one is load-bearing, this is
            # convenience. But say so: a share that silently stops working
            # leaves the pair drifting with both nodes reporting healthy.
            _jrn.record(_jrn.CH_TIMER, _jrn.OK_ERROR, 'nightly cert-share aborted',
                        error='%s: %s' % (type(exc).__name__, exc), by='timer')
            print('cert-share error:', exc)

        # [SATOM-RENEW-ARCHIVE] Pull the peer's renewal journal into a
        # primary-owned archive under data/.
        #
        # The journal is node-local for a reason that has not changed: the
        # standby's database is a read-only replica, so the node that fails to
        # renew is exactly the node that cannot write a row about its own
        # failure, and data/ is no good for the standby either because the
        # datasync pulls it with --delete. What that leaves is a journal with
        # no copy anywhere -- and on this estate the usual consolation ("the
        # other node still has it") is false, because both nodes and the
        # external backup host share a hypervisor.
        #
        # Direction is what makes this work: the standby pulls data/ FROM the
        # primary, so a file the PRIMARY writes propagates instead of being
        # deleted. archive_refresh() is inert on a standby by design.
        #
        # Wired here rather than left to a page render: an archive that only
        # updates when somebody opens the Renewals page is an archive that is
        # empty on the day the node it protects is gone.
        try:
            arch = _jrn.archive_refresh()
            if arch:
                print('cert-renew archive:', arch)
        except Exception as exc:  # noqa: BLE001
            print('cert-renew archive error:', exc)

    @app.cli.command('cert-autopull')
    def cert_autopull_cmd():
        """Force a one-off autopull of the imported cert from the configured
        source (ignores the mode gate). For testing the 'autopull' renewal path."""
        from ..services import cert_service as _cs
        try:
            print('cert-autopull:', _cs.autopull(by='manual', force=True))
        except Exception as exc:  # noqa: BLE001
            print('cert-autopull error:', exc)

    @app.cli.command('alerts-run')
    @click.option('--dry-run', is_flag=True, help='Evaluate only; send nothing.')
    @click.option('--force', is_flag=True, help='Ignore the per-alert cooldown.')
    def alerts_run_cmd(dry_run, force):
        """Evaluate the proactive health checks and dispatch new alerts by email +
        in-app bell. Invoked by satom-alerts.timer; runs on every node."""
        from ..services import alerts as _al
        try:
            res = _al.run(force=force, dry_run=dry_run)
            print('alerts-run:', res)
            # An alert can start automations (a recovery runbook). They run
            # on job threads of THIS process, which exits next: wait for them,
            # or they die mid-walk and stay "running" (2026-11-07).
            from ..services import jobs as _jobs
            from ..services import studio_flow as _sf
            left = _jobs.wait_background(_sf.RUN_TIMEOUT + 30)
            if left:
                print('alerts-run: %d automation job(s) still running at exit, '
                      'closed as interrupted by the next sweep: %s'
                      % (len(left), ', '.join(left)))
            # A run that found something and reached NOBODY exits non-zero, so
            # the timer's unit goes ``failed`` and the operator sees it in
            # systemctl and on the Monitoring page. Silent delivery failure is
            # how "Relay access denied" survived for weeks behind a summary
            # line that said the alerts had been dispatched.
            if res.get("fresh") and not res.get("channels"):
                print('alerts-run: DELIVERED NOTHING —',
                      '; '.join(res.get('delivery_failed') or ['unknown']))
                raise SystemExit(1)
        except SystemExit:
            raise
        except Exception as exc:  # noqa: BLE001
            print('alerts-run error:', exc)

    @app.cli.command('preflight')
    @click.option('--label', default='', help='Free-text label for the snapshot.')
    @click.option('--out', default=None, help='Write the snapshot JSON here '
                  '(default: data/flight/last-preflight.json).')
    def preflight_cmd(label, out):
        """Capture a health baseline BEFORE a risky change (upgrade / restore).
        Saves it so 'postflight' can diff against it."""
        from ..services import preflight as _pf
        import json as _json
        snap = _pf.snapshot(label or 'preflight')
        path = _pf.save(snap, out)
        print('preflight saved:', path)
        print(_json.dumps({'health': snap['health'], 'git': snap['git'].get('head'),
                           'devices': {k: v.get('reachable') for k, v in snap['devices'].items()}
                           if isinstance(snap['devices'], dict) and 'error' not in snap['devices']
                           else snap['devices']}, indent=2))

    @app.cli.command('postflight')
    @click.option('--baseline', default=None, help='Baseline snapshot path '
                  '(default: the last preflight).')
    @click.option('--label', default='', help='Free-text label for the after-snapshot.')
    def postflight_cmd(baseline, label):
        """Capture a health snapshot AFTER a risky change and diff it against the
        preflight baseline. Exits non-zero if a regression is detected."""
        from ..services import preflight as _pf
        import json as _json, sys as _sys
        try:
            before = _pf.load(baseline)
        except Exception as exc:  # noqa: BLE001
            print('postflight: cannot load baseline:', exc)
            _sys.exit(2)
        after = _pf.snapshot(label or 'postflight')
        verdict = _pf.compare(before, after)
        print(_json.dumps(verdict, indent=2))
        if not verdict['passed']:
            print('POSTFLIGHT FAILED — regressions detected.')
            _sys.exit(1)
        print('postflight OK — no regressions.')

    @app.cli.command('canary-restore')
    @click.option('--device', required=True, help='Appliance name (e.g. fweb-01).')
    @click.option('--apply', 'do_apply', is_flag=True, default=False,
                  help='ACTUALLY upload+apply (DESTRUCTIVE — device reboots). '
                       'Omit for a safe dry-run.')
    @click.option('--method', default='ssh',
                  help='Safety-backup capture transport: ssh|rest|auto (default ssh — '
                       'plaintext, diffable).')
    def canary_restore_cmd(device, do_apply, method):
        """Config-restore canary, wrapped in the preflight/postflight harness.

        SAFE steps (always run): preflight snapshot → capture a FRESH on-box
        backup (the rollback artifact) → restore DRY-RUN (resolves the endpoint,
        sends nothing). With --apply it additionally uploads that SAME just-taken
        config back (a neutral re-apply) and the box reboots; then it waits for
        the device to return and runs a postflight comparison.

        The default (no --apply) is non-destructive end-to-end. Fire --apply only
        in a maintenance window: the multipart field name is still unconfirmed and
        a real restore reboots the appliance."""
        import sys as _sys, time as _time, socket as _socket
        from ..services import preflight as _pf, backup as _bk
        from ..models import Appliance
        appl = Appliance.query.filter_by(name=device).first()
        if not appl:
            print('canary: no appliance named %r' % device); _sys.exit(2)

        pre = _pf.snapshot('canary-%s' % device)
        _pf.save(pre)
        devs = pre.get('devices') or {}
        reachable = devs.get(device, {}).get('reachable') if isinstance(devs, dict) else None
        print('preflight: %s reachable=%s | health_ok=%s' % (
            device, reachable, pre.get('health', {}).get('ok')))
        if not reachable:
            print('canary: %s is not reachable — aborting before any change.' % device)
            _sys.exit(1)

        cb = _bk.fetch_device_backup_auto(appl, created_by='canary', method=method)
        print('safety backup (ROLLBACK ARTIFACT): %s (%s bytes)' % (
            cb.stored_path, getattr(cb, 'size_bytes', '?')))
        with open(cb.stored_path, 'rb') as fh:
            data = fh.read()

        client = appl.build_client(timeout=60)
        plan = _bk.restore(client, data, cb.filename, dry_run=not do_apply)
        print('restore plan: dry_run=%s endpoint=%s size=%s ok=%s' % (
            plan.get('dry_run'), plan.get('endpoint'), plan.get('size'), plan.get('ok')))
        print('  ' + str(plan.get('message', '')))

        if not do_apply:
            print('DRY-RUN complete — nothing was sent. To fire for real (device '
                  'REBOOTS), re-run in a maintenance window with --apply.')
            return

        # ---- destructive path (maintenance window only) ----
        print('APPLY: uploaded — device is applying config and rebooting. '
              'Waiting for it to return...')
        host, port = appl.host, int(appl.port or 443)
        deadline = _time.time() + 600
        back = False
        while _time.time() < deadline:
            try:
                with _socket.create_connection((host, port), timeout=5):
                    back = True
                    break
            except Exception:  # noqa: BLE001
                _time.sleep(10)
        if not back:
            print('canary: %s did NOT return within 600s — restore the rollback '
                  'artifact from the console: %s' % (device, cb.stored_path))
            _sys.exit(1)
        _time.sleep(15)  # let services settle past TCP-up
        post = _pf.snapshot('canary-%s-after' % device)
        verdict = _pf.compare(pre, post)
        print('postflight passed=%s' % verdict['passed'])
        for r in verdict['regressions']:
            print('  REGRESSION:', r)
        print('rollback artifact retained at %s' % cb.stored_path)
        _sys.exit(0 if verdict['passed'] else 1)

    # ``flask apilib ...`` — the API library's operator commands.
    from ..cli_apilib import apilib_cli
    app.cli.add_command(apilib_cli)
    # ``flask knowledge ...`` — knowledge packs from the feed (satom CLI backend).
    from ..cli_knowledge import knowledge_cli
    app.cli.add_command(knowledge_cli)
    # ``flask naming discover`` — Naming Discovery (backend of `satom get device naming`).
    from ..cli_naming import naming_cli
    app.cli.add_command(naming_cli)
    # ``flask not-in-gui inventory`` — backend of `satom get device not-in-gui`.
    from ..cli_not_in_gui import not_in_gui_cli
    app.cli.add_command(not_in_gui_cli)
