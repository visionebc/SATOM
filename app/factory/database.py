"""Schema upkeep and seeds at boot, and the ``create-db`` command."""
from __future__ import annotations

import logging
import os

import click

from ..extensions import db


def register(app) -> None:
    from .. import (
        ADMIN_PASSWORD_ENV, _assign_missing_profiles, _seed_acme_providers, _seed_admin,
        _seed_adoms, _seed_analytics_boards, _seed_capacity, _seed_cr_types, _seed_profiles,
        _seed_registry, _seed_reports, _seed_themes, is_schema_command, widen_plan)

    @app.cli.command('create-db')
    def create_db_cmd():
        """Initialise database tables and seed the first admin user.

        The admin's password is $SATOM_ADMIN_PASSWORD or, when unset, a random
        one written to a 0600 file whose path is printed (never the password).
        """
        db.create_all()
        from ..models import User
        if User.query.count() == 0:
            path = _seed_admin()
            if User.query.count() == 0:
                raise click.ClickException(
                    'no admin user was created — see the error logged above')
            if path:
                print('Admin user created: admin — generated password in %s' % path)
            else:
                print('Admin user created: admin — password from $%s' % ADMIN_PASSWORD_ENV)
        else:
            print('Database already contains users — skipping seed.')

    def _ensure_widths():
        """Widen VARCHAR columns that the models grew after the table existed.

        ``db.create_all()`` never ALTERs an existing table, and
        :func:`_ensure_columns` only ADDs — so a column whose model declaration
        grew (``String(16)`` -> ``String(32)``) stays narrow forever on an
        installation that predates the change.  That is not cosmetic: the ADOM
        key ``fortiauthenticator`` is 18 characters, so the first row written
        for the fourth product fails with ``StringDataRightTruncation`` on a
        column the model believes is wide enough.  The failures land late — an
        audit row, an alert, an API token — long after the operator registered
        the appliance and concluded it worked.

        Derived from the model metadata rather than a hand-written list, so a
        future widening needs no second edit here.  **Only ever widens**:
        narrowing can truncate real data, so a model that shrinks is ignored.
        Widening a ``varchar`` in PostgreSQL is a catalog-only change (no table
        rewrite) and replicates to the standby through WAL like any other DDL.
        SQLite does not enforce ``VARCHAR`` length at all, so it is skipped.
        """
        from sqlalchemy import inspect, text

        # SQLite does not enforce VARCHAR length, so there is nothing to widen
        # and ALTER COLUMN TYPE is not supported there either.
        if db.engine.dialect.name == 'sqlite':
            return
        insp = inspect(db.engine)
        live_widths = {}
        try:
            for name in insp.get_table_names():
                live_widths[name] = {
                    c['name']: getattr(c.get('type'), 'length', None)
                    for c in insp.get_columns(name)
                }
        except Exception:  # noqa: BLE001 — never block boot on a migration
            return

        for table, col, want in widen_plan(db.metadata.sorted_tables,
                                           live_widths):
            try:
                db.session.execute(text(
                    'ALTER TABLE %s ALTER COLUMN %s TYPE VARCHAR(%d)'
                    % (table, col, want)))
                db.session.commit()
            except Exception:  # noqa: BLE001
                db.session.rollback()

    def _ensure_columns():
        """Idempotently add columns introduced after a table already existed.

        ``db.create_all()`` never ALTERs existing tables, so a new column on a
        pre-existing table (e.g. ``templates.exceptions``) must be added here.
        Safe on every boot — a column that is already present is a no-op.
        """
        from sqlalchemy import inspect, text
        adds = {
            # --- edit lease per editor tab (2026-11-04, migration leasetok01) ---
            'resource_locks': [('owner_token', 'VARCHAR(64)')],
            # --- undo of a recorded change (2026-12-29, migration opsemer01) ---
            'change_history': [
                ('sub_mkey', "VARCHAR(256) DEFAULT '' NOT NULL"),
                ('pkey', "VARCHAR(256)"),
                ('error', "TEXT DEFAULT '' NOT NULL"),
                ('undo_of', "VARCHAR(24) DEFAULT '' NOT NULL"),
            ],
            # --- FORGE controls of the three products (2026-12-28, migration forge01) ---
            'forge_imports': [('control', 'TEXT')],
            # --- verdict on a machine learning detection (2026-12-28, migration mlverdict01) ---
            'sentinel_event': [
                ('verdict', "VARCHAR(16) DEFAULT '' NOT NULL"),
                ('verdict_by', "VARCHAR(120) DEFAULT '' NOT NULL"),
                ('verdict_at', "TIMESTAMP"),
                ('verdict_sent', "BOOLEAN DEFAULT FALSE NOT NULL"),
            ],
            # --- where a block is enforced (2026-12-22, migration ipblock01) ---
            'sentinel_block_entry': [
                ('place', "VARCHAR(16) DEFAULT 'fortigate' NOT NULL"),
                ('vip', "VARCHAR(64) DEFAULT '' NOT NULL"),
                ('vip_label', "VARCHAR(300) DEFAULT '' NOT NULL"),
            ],
            # --- Wiki article description (2026-10-16, migration wiki02) ---
            'wiki_articles': [
                ('summary', "VARCHAR(300) DEFAULT '' NOT NULL"),
                # --- drafts + versions (2026-10-16, migration wiki03) ---
                ('draft_data', "TEXT"),
                ('draft_rev', "INTEGER DEFAULT 0 NOT NULL"),
                ('draft_saved_at', "TIMESTAMP"),
                ('draft_user_id', "INTEGER REFERENCES users(id) ON DELETE SET NULL"),
            ],
            'wiki_revisions': [
                ('summary', "VARCHAR(300) DEFAULT '' NOT NULL"),
            ],
            # --- ADOM confinement per profile (2026-10-15) ---
            # '' = every ADOM, which is what every existing profile grants.
            'profiles': [
                ('adoms', "TEXT DEFAULT '' NOT NULL"),
                # --- Apps-only profiles (2026-10-30, migration appscope01) ---
                ('kind', "VARCHAR(16) DEFAULT 'console' NOT NULL"),
            ],
            # --- artifact -> Web Protection Profile attribution (2026-08-25) ---
            # NULLABLE, NO DEFAULT, NO BACKFILL. NULL means "nobody attributed
            # this edge", which is what every row derived before today truly is.
            # A DEFAULT '' would have silently re-labelled all of them as
            # "bound on the server policy itself" — a claim the walk never made.
            'waf_artifact_ref': [
                ('wpp_mkey', 'VARCHAR(255)'),
            ],
            # --- API library: CLI channel metadata (apilib05_cli_channel) ---
            # NULLABLE, no backfill: a fact folded before the column existed
            # came from a REST source, which carries no channel metadata.
            'api_lib_endpoint_fact': [
                ('attrs', 'JSON'),
            ],
            'api_lib_field_fact': [
                ('attrs', 'JSON'),
            ],
            # --- API packs 3.0: who wrote a rename (apipack06_knowledge_lanes) ---
            # Every row that exists before the column is an operator's map.
            'api_lib_field_map': [
                ('status', "VARCHAR(16) DEFAULT 'active' NOT NULL"),
                ('origin', "VARCHAR(128) DEFAULT 'local' NOT NULL"),
            ],
            # --- SoT: which ADOM, and whether the payload is still here ---
            # product DEFAULTS to '' rather than a family: a version recorded
            # before the column existed was not filed under FortiWeb, it was
            # not filed at all, and sot_store.backfill_products() resolves it
            # from the same authority record() uses. evacuated_at is NULL for
            # every existing row, which is true — nothing has left yet.
            'sot_version': [
                ('product', "VARCHAR(32) DEFAULT ''"),
                ('evacuated_at', 'TIMESTAMP'),
            ],
            # --- IPAM reservation handle + pool (2026-08-27) ---
            # Nullable, no backfill. A run that predates these columns took its
            # address before SATOM could record a handle, so NULL is the true
            # answer: rollback must not pretend it can release it.
            'provision_runs': [
                ('ip_ref', 'VARCHAR(128)'),
                ('ip_pool', 'VARCHAR(128)'),
                # --- which backend acted (2026-08-28) ---
                # NULLABLE, NO DEFAULT, NO BACKFILL. A run that predates these
                # took its address from the one provider there was, so NULL is
                # the true answer: rollback re-resolves and says so, rather
                # than claiming a backend id nobody recorded.
                ('ip_backend_id', 'INTEGER'),
                ('dns_backend_id', 'INTEGER'),
                # --- baseline at profile_applied (2026-10-27) ---
                # '' / NULL on older runs is the truth: they were created
                # without a classification and never pushed a baseline.
                ('zone', "VARCHAR(128) DEFAULT ''"),
                ('line', "VARCHAR(128) DEFAULT ''"),
                ('department', "VARCHAR(128) DEFAULT ''"),
                ('baseline_id', 'INTEGER'),
                ('baseline_job_id', "VARCHAR(64) DEFAULT ''"),
            ],
            'templates': [
                ('exceptions', 'TEXT'),
                ('status', "VARCHAR(16) DEFAULT 'pending'"),
                ('reject_reason', 'TEXT'),
                ('reviewed_by', 'VARCHAR(64)'),
                ('reviewed_at', 'DATETIME'),
                ('product', "VARCHAR(32) DEFAULT 'fortiweb'"),
                # --- firmware / API stamp (services.template_compat) ---
                # source_firmware DEFAULTS to '' and provenance to 'legacy':
                # a row saved before the stamp existed was authored against
                # SOME build, and nobody wrote down which. '' says exactly
                # that; any version filled in here would be invented.
                ('source_firmware', "VARCHAR(32) DEFAULT ''"),
                ('api_version', "VARCHAR(16) DEFAULT ''"),
                ('source_appliance_id', 'INTEGER'),
                ('source_appliance', "VARCHAR(128) DEFAULT ''"),
                ('provenance', "VARCHAR(16) DEFAULT 'legacy'"),
                ('compat_check', 'TEXT'),
                ('validated_builds', 'TEXT'),
                ('adapted_from_id', 'INTEGER'),
                # NULLABLE, no backfill: no template decided a new field
                # before the decision existed.
                ('field_decisions', 'TEXT'),
            ],
            # Advisor per-message telemetry. NULLABLE with NO default on
            # purpose: every row that predates the feature keeps NULL, which
            # reads as "never measured" rather than a fabricated 0 ms / 0
            # tokens for exchanges the product never timed.
            'advisor_messages': [
                ('duration_ms', 'INTEGER'),
                ('prompt_tokens', 'INTEGER'),
                ('completion_tokens', 'INTEGER'),
                ('stopped', 'BOOLEAN DEFAULT FALSE'),
            ],
            'users': [
                ('profile_id', 'INTEGER'),
                ('auth_source', "VARCHAR(16) DEFAULT 'local'"),
                ('totp_secret', 'VARCHAR(512)'),
                ('totp_enabled', 'BOOLEAN DEFAULT FALSE'),
                ('recovery_email', 'VARCHAR(256)'),
                ('backup_codes', 'TEXT'),
                ('totp_last_step', 'INTEGER'),
                ('failed_logins', 'INTEGER DEFAULT 0'),
                ('locked_until', 'TIMESTAMP'),
                # --- app accounts pinned to a directory connection (appscope01) ---
                ('login_connection_id', 'INTEGER'),
            ],
            # Install-vs-upgrade split (see models_firmware.FirmwareImage).
            # Additive with a default, so every pre-existing row keeps meaning
            # exactly what it meant: an upgrade image.
            'firmware_images': [
                ('image_kind', "VARCHAR(16) DEFAULT 'upgrade'"),
                ('hypervisor', "VARCHAR(16) DEFAULT ''"),
                # '' = universal: what every image predating the column was.
                ('platform', "VARCHAR(8) DEFAULT ''"),
            ],
            'appliances': [
                # --- restore drill target (2026-12-29, migration opsprev01) ---
                ('drill_target', 'BOOLEAN DEFAULT FALSE NOT NULL'),
                # --- the chassis serial, read off the status call (2026-08-30) ---
                # NULLABLE, NO DEFAULT, NO BACKFILL. NULL means "never
                # observed"; a DEFAULT '' would claim every pre-existing device
                # was asked and answered nothing — the attestation lie
                # firmware_probe refuses to tell about firmware_checked_at.
                # Merged into THIS entry rather than added as a second
                # 'appliances' key: a repeated key collapses silently and every
                # column under the earlier copy is never added. That is exactly
                # what happened on the first attempt at this change.
                ('serial', 'VARCHAR(64)'),
                ('serial_checked_at', 'TIMESTAMP'),
                ('hw_type', "VARCHAR(16) DEFAULT 'unknown'"),
                ('model', 'VARCHAR(128)'),
                ('datasheet_filename', 'VARCHAR(256)'),
                ('firmware', 'VARCHAR(64)'),
                # NULLABLE with NO default: every row predating the live
                # firmware check reads as "never verified", which is the truth.
                # A default of now() would have backdated an attestation onto
                # 10 devices nobody ever probed.
                ('firmware_checked_at', 'TIMESTAMP'),
                ('maintenance', 'BOOLEAN DEFAULT FALSE'),
                # --- the name the device calls itself (2026-08-27) ---
                # Nullable, no backfill, NO DEFAULT. NULL means "never
                # observed", which is the truth for every row predating the
                # probe. A DEFAULT '' would be the same value the probe writes
                # for a device that answered without one (FortiAuthenticator's
                # status payload carries no hostname at all) — two different
                # facts under one value, indistinguishable afterwards.
                ('device_hostname', 'VARCHAR(255)'),
                ('device_hostname_at', 'TIMESTAMP'),
                # --- separate CLI login (2026-10-09) ---
                # NULL = SSH uses the API credential, which is what every row
                # predating the column did.
                ('ssh_password_enc', 'TEXT'),
                # --- separate CLI user (2026-10-14) ---
                # NULL = SSH logs in as ``username``, which is what every row
                # predating the column did. A FortiGate registered with a REST
                # api-user needs an admin login here to open SSH at all.
                ('ssh_username', 'VARCHAR(64)'),
            ],
            # Interface PURPOSE (2026-08-17). Additive with a default of
            # 'unspecified' so every port documented before the field reads as
            # NOT DECLARED — which is the truth. Backfilling a guess (e.g.
            # "the port holding the management IP must be management") would
            # hand the clone/migrate gate a declaration no human ever made.
            'appliance_interfaces': [
                ('role', "VARCHAR(32) DEFAULT 'unspecified'"),
                ('segment', 'VARCHAR(128)'),
            ],
            'managed_certificate': [
                ('superseded_at', 'TIMESTAMP'),
                ('revoked_at', 'TIMESTAMP'),
                # --- origin + per-cert rotation windows (certrot01) ---
                # Every row that predates these was signed by the configured
                # CA with a SATOM-made key, so those two defaults are true.
                # The windows stay NULL = "the class / policy default", which
                # is what those rows always followed.
                ('origin', "VARCHAR(16) DEFAULT 'signer' NOT NULL"),
                ('key_origin', "VARCHAR(16) DEFAULT 'satom' NOT NULL"),
                ('auto_renew', 'BOOLEAN DEFAULT TRUE NOT NULL'),
                ('renew_before_days', 'INTEGER'),
                ('swap_after_days', 'INTEGER'),
                ('remove_after_days', 'INTEGER'),
                ('retain_days', 'INTEGER'),
                ('revoke_superseded', 'BOOLEAN'),
                ('swap_due_at', 'TIMESTAMP'),
                ('swapped_at', 'TIMESTAMP'),
                ('removed_at', 'TIMESTAMP'),
                ('archived_at', 'TIMESTAMP'),
                # --- certificate providers (spoflow01) ---
                ('provider', "VARCHAR(64) DEFAULT ''"),
            ],
            'wpp_exceptions': [
                # --- review date (2026-12-29, migration opsprev01) ---
                ('review_on', 'DATE'),
                ('review_note', 'TEXT'),
                ('review_notified', 'DATE'),
                ('stale', 'BOOLEAN DEFAULT FALSE'),
                ('stale_reason', 'TEXT'),
                # --- identity + fleet library link (2026-08-27) ---
                # Appended to the EXISTING key on purpose. A second
                # 'wpp_exceptions' entry lower in this literal is not a merge:
                # Python keeps the last one and the earlier columns are never
                # added — no error, no log line, and the first save 500s on a
                # column the model says exists. That is exactly what happened
                # while writing this; tests/test_schema_migration_keys.py is
                # the guard, and it reads the SOURCE because by the time this
                # dict is built the duplicates have already collapsed.
                # NULLABLE, NO DEFAULT, NO BACKFILL: a carve-out authored
                # before the versioner has no history and belongs to no
                # library item.
                ('lineage', 'VARCHAR(40)'),
                ('library_uid', 'VARCHAR(40)'),
                # --- firmware / API stamp (services.exception_compat) ---
                # DEFAULT '' and NO BACKFILL: a carve-out authored before the
                # stamp was written against SOME build and nobody recorded
                # which; the appliance's build today may not be that one.
                ('source_firmware', "VARCHAR(32) DEFAULT ''"),
                ('api_version', "VARCHAR(16) DEFAULT ''"),
            ],
            'exception_library': [
                ('source_firmware', "VARCHAR(32) DEFAULT ''"),
                ('api_version', "VARCHAR(16) DEFAULT ''"),
            ],
            # --- the chassis a row's artefacts belong to (2026-08-30) ---
            # DEFAULT '' and NOT backfilled here: "" means "not established
            # yet", which DeviceIdentity.chassis reads as "its own chassis".
            # A DEFAULT of the slug is impossible in one ALTER anyway, and
            # device_identity.reconcile() is the one writer that may go and
            # ASK (appliance row first, the device's own snapshot second).
            'device_identity': [
                ('chassis_slug', "VARCHAR(128) DEFAULT ''"),
                ('adom', "VARCHAR(64) DEFAULT ''"),
            ],
            # --- product/ADOM separation (2026-07-07) ---
            'audit_logs': [
                ('product', "VARCHAR(32) DEFAULT ''"),
            ],
            'notifications': [
                ('product', "VARCHAR(32) DEFAULT ''"),
            ],
            'baselines': [
                ('product', "VARCHAR(32) DEFAULT 'fortiweb'"),
            ],
            'scheduled_action': [
                ('product', "VARCHAR(32) DEFAULT 'fortiweb'"),
            ],
            'db_reports': [
                ('builtin', 'BOOLEAN DEFAULT FALSE'),
            ],
            # --- Plugin Studio input parameters (selectors) ---
            'plugins': [
                ('params', "TEXT DEFAULT '[]'"),
            ],
            # --- Plugin Studio app packages (spoflow01) ---
            'studio_apps': [
                ('pkg_version', 'VARCHAR(32)'),
                ('pkg_signer', 'VARCHAR(64)'),
                # --- every plugin is an app (appkind01) ---
                ('kind', "VARCHAR(16) DEFAULT 'flow'"),
                ('script_slug', 'VARCHAR(48)'),
                ('enabled', 'BOOLEAN DEFAULT TRUE'),
                # --- app designer (appdesign01) ---
                ('design_json', "TEXT DEFAULT '{}'"),
                # --- the app's own sign-in (appscope01) ---
                ('login_json', "TEXT DEFAULT '{}'"),
            ],
            # --- Analytics: dashboard variables (one board, whole fleet) ---
            'monitor_dashboard': [
                ('variables', "TEXT DEFAULT ''"),
            ],
            # --- Deep monitors: box CPU / memory split out of the proxyd probe ---
            'monitor_panel': [
                ('vm_expr', 'VARCHAR(500)'),
                ('vm_legend', 'VARCHAR(120)'),
                ('vm_unit', 'VARCHAR(24)'),
            ],
            'monitor_probe': [
                ('warn_pct', 'INTEGER DEFAULT 80'),
                ('crit_pct', 'INTEGER DEFAULT 95'),
                # --- REST monitor API probes (sessions / throughput) ---
                ('warn_num', 'DOUBLE PRECISION DEFAULT 0'),
                ('crit_num', 'DOUBLE PRECISION DEFAULT 0'),
                # --- targeted, expiring suppression (2026-08-06) ---
                ('suppress_until', 'TIMESTAMP'),
                ('suppress_reason', "VARCHAR(200) DEFAULT ''"),
            ],
            # --- AppID-scoped API tokens (Phase 2 enforcement) ---
            'api_tokens': [
                ('capabilities', "TEXT DEFAULT '[]'"),
                ('app_ids', "TEXT DEFAULT '[]'"),
            ],
            # --- the version a pre-flight was run TOWARDS (2026-09-21) ---
            # NULLABLE, NO DEFAULT, NO BACKFILL. A run stored before this
            # column was taken without anybody declaring a destination, and a
            # DEFAULT '' would be indistinguishable from the value a future
            # writer stores for "asked and answered nothing" -- two different
            # facts under one value, which is the attestation lie the
            # 'appliances' entry above refuses to tell about firmware.
            'upgrade_prep': [
                ('target_version', 'VARCHAR(32)'),
            ],
            # Web attack signatures of the FortiADCs beside the IPS ones (2026-12-30):
            # every row stored before was an IPS signature.
            'ips_signatures': [
                ('family', "VARCHAR(8) NOT NULL DEFAULT 'ips'"),
                ('category', "VARCHAR(255) NOT NULL DEFAULT ''"),
                ('description', "TEXT NOT NULL DEFAULT ''"),
            ],
            # Change-request end-of-window notification (2026-08-09). NULLABLE
            # with no default: a CR created before the feature reads as "never
            # notified" rather than claiming a send that never happened.
            'change_request': [
                ('notify_to', 'TEXT'),
                # The change-type wording frozen at approval (2026-08-10).
                # NULL on every pre-existing row on purpose: those changes were
                # signed against the only wording that ever existed for them,
                # so rendering them live is not a drift, it is the truth.
                ('doc_profile', 'TEXT'),
                ('final_notified_at', 'TIMESTAMP'),
                # --- cross-system orchestration (NetBox window + CRQ hooks) ---
                # approval_mode defaults to 'manual' so a CR that predates the
                # feature is NOT retroactively gated on an external approver it
                # never had - that would strand every existing change request.
                ('approval_mode', "VARCHAR(16) DEFAULT 'manual'"),
                ('external_approved_at', 'TIMESTAMP'),
                ('external_approved_by', 'VARCHAR(64)'),
                ('crq_ref', 'VARCHAR(128)'),
                ('crq_url', 'VARCHAR(512)'),
                ('mw_ref', 'VARCHAR(512)'),
                ('mw_state', "VARCHAR(16) DEFAULT 'none'"),
                ('integration_log', 'TEXT'),
                # --- formal change document + frozen evidence (2026-08-09) ---
                # ref/owner/doc_lang are NULLABLE with no backfill: a CR raised
                # before the document existed has no change-id of record, and
                # inventing one now would print a reference nobody can look up.
                ('ref', 'VARCHAR(32)'),
                ('owner', 'VARCHAR(64)'),
                ('doc_lang', "VARCHAR(8) DEFAULT 'en'"),
                ('inventory_at', 'TIMESTAMP'),
                ('prep_id', 'INTEGER'),
                # --- batched rollouts: one wave = one change (2026-08-11) ---
                # Nullable with no backfill. A change raised before waves
                # existed is not "wave 0 of 0" — it is not part of a batched
                # rollout at all, and a zero would render as a wave that never
                # ran.
                ('wave_group', 'VARCHAR(40)'),
                ('wave_index', 'INTEGER'),
                ('wave_total', 'INTEGER'),
            ],
        }
        # NOTE: a repeated key in the literal above is a SILENT loss — Python
        # keeps the last one and every column under the earlier copy is never
        # added. No error, no log line; the feature just 500s on a column the
        # model says exists. Caught for real on 2026-08-11 when the wave columns
        # were appended under a second 'change_request' key. It cannot be
        # guarded from here (by the time this line runs the duplicates have
        # already collapsed), so the guard reads the SOURCE:
        # tests/test_schema_migration_keys.py.
        insp = inspect(db.engine)
        added: set[tuple[str, str]] = set()
        for table, cols in adds.items():
            try:
                if not insp.has_table(table):
                    continue
                existing = {c['name'] for c in insp.get_columns(table)}
                for col, ddl in cols:
                    if col not in existing:
                        db.session.execute(text(f'ALTER TABLE {table} ADD COLUMN {col} {ddl}'))
                        db.session.commit()
                        added.add((table, col))
            except Exception:  # noqa: BLE001 — never block boot on a migration
                db.session.rollback()

        # When the approval column is first introduced, existing templates
        # predate the workflow (admin-authored) -> treat them as APPROVED so the
        # fleet keeps working; new saves still default to 'pending'.
        if ('users', 'auth_source') in added:
            try:
                db.session.execute(text(
                    "UPDATE users SET auth_source='local' "
                    "WHERE auth_source IS NULL OR auth_source=''"))
                db.session.commit()
            except Exception:  # noqa: BLE001
                db.session.rollback()

        if ('templates', 'status') in added:
            try:
                db.session.execute(text(
                    "UPDATE templates SET status='approved' "
                    "WHERE status IS NULL OR status='' OR status='pending'"))
                db.session.commit()
            except Exception:  # noqa: BLE001
                db.session.rollback()

        # --- artifact refs: the edge key gains the profile (2026-08-25) ---
        # One artifact reached through TWO profiles is two rows. Under the old
        # 4-column unique key the second insert violated the constraint and the
        # walk lost it, so a content-routing policy under-reported precisely the
        # profiles that make it hard to migrate. Best-effort; never blocks boot.
        #
        # Every step below runs on EVERY create_app() -- each timer tick of
        # every CLI -- so in steady state it must issue NO DDL: even an
        # ``ALTER TABLE ... DROP CONSTRAINT IF EXISTS`` that drops nothing
        # takes an ACCESS EXCLUSIVE lock and waits in the lock queue, and
        # every reader of the table waits behind it (a1, 2026-10-25: a
        # request holding a read lock + these ALTERs = the table unreadable
        # for 20 minutes). Look first, change only what is still old.
        def _unique_cols(table, name):
            for u in insp.get_unique_constraints(table):
                if u.get('name') == name:
                    return list(u.get('column_names') or [])
            return None

        def _has_unique(table, name):
            return _unique_cols(table, name) is not None

        def _has_index(table, name):
            return any(i.get('name') == name for i in insp.get_indexes(table))
        try:
            if insp.has_table('waf_artifact_ref'):
                # Only the OLD 4-column key is dropped: the model declares the
                # new 5-column one under the same name, so a fresh database
                # has it (and SQLite could not drop it anyway).
                edge = _unique_cols('waf_artifact_ref', 'uq_waf_artifact_ref_edge')
                if edge is not None and 'wpp_mkey' not in edge:
                    db.session.execute(text(
                        'ALTER TABLE waf_artifact_ref '
                        'DROP CONSTRAINT IF EXISTS uq_waf_artifact_ref_edge'))
                if not _has_index('waf_artifact_ref', 'ix_waf_artifact_ref_edge'):
                    db.session.execute(text(
                        'CREATE UNIQUE INDEX IF NOT EXISTS ix_waf_artifact_ref_edge '
                        'ON waf_artifact_ref '
                        '(appliance_id, policy_mkey, kind, name, wpp_mkey)'))
                db.session.commit()
        except Exception:  # noqa: BLE001 — never block boot on a migration
            db.session.rollback()

        # --- AppID goes GLOBAL (cross-product) 2026-07-09 ---
        # The catalog was keyed (product, app_id) with product='fortiweb'. AppIDs
        # now span FortiWeb + FortiADC, so the key is app_id alone and product is
        # the constant 'global'. Drop the old composite unique, collapse product,
        # add a name-only unique INDEX (distinct name so a fresh DB's model-level
        # UniqueConstraint never clashes). Best-effort; never blocks boot.
        try:
            if insp.has_table('app_ids'):
                if _has_unique('app_ids', 'uq_appid_product_key'):
                    db.session.execute(text(
                        'ALTER TABLE app_ids DROP CONSTRAINT IF EXISTS uq_appid_product_key'))
                db.session.execute(text(
                    "UPDATE app_ids SET product='global' WHERE product <> 'global'"))
                if not _has_index('app_ids', 'ix_appid_uq'):
                    db.session.execute(text(
                        'CREATE UNIQUE INDEX IF NOT EXISTS ix_appid_uq ON app_ids (app_id)'))
                db.session.commit()
        except Exception:  # noqa: BLE001 — never block boot on a migration
            db.session.rollback()


    def _relax_probe_thresholds():
        """Let a probe say "inherit", and hand the never-chosen rows back.

        Two steps, both one-shot and both guarded, because they are the only
        migration in this file that CHANGES EXISTING DATA.

        1. ``warn_ms`` / ``tls_warn_days`` / ``stale_after_h`` were NOT NULL, so
           the column could not express "inherit" at all. (``warn_pct`` and the
           two ``*_num`` columns were already nullable in the database even
           though the model claimed otherwise.)

        2. Every probe created before 2026-08-06 was stamped with the discovery
           literal. Blanking a column that still holds EXACTLY that literal
           hands the row back to the scope default -- which is seeded to the
           same number, so behaviour is unchanged on the day of the migration
           and tunable from then on. A column holding anything else is a value
           somebody chose and is left alone; in particular a ``0`` means "never
           page me for this level" and inheriting over it would start paging.

        Guarded by a marker setting: without it, an operator who later sets a
        threshold back to exactly 80 would have it silently blanked on the next
        boot.
        """
        from sqlalchemy import inspect, text
        from ..models import AppSetting, db as _db

        MARK = "thresholds.inherit_migrated"
        insp = inspect(_db.engine)
        if not insp.has_table("monitor_probe"):
            return
        # Only a column still NOT NULL: this runs on every create_app(), and
        # an ALTER that changes nothing still takes an ACCESS EXCLUSIVE lock
        # (see _ensure_columns).
        nullable = {c['name']: c.get('nullable', True)
                    for c in insp.get_columns("monitor_probe")}
        for col in ("warn_ms", "tls_warn_days", "stale_after_h"):
            if nullable.get(col, True):
                continue
            try:
                _db.session.execute(text(
                    "ALTER TABLE monitor_probe ALTER COLUMN %s DROP NOT NULL" % col))
                _db.session.commit()
            except Exception:  # noqa: BLE001 -- SQLite has no DROP NOT NULL
                _db.session.rollback()
        try:
            if AppSetting.get(MARK, "") == "1":
                return
        except Exception:  # noqa: BLE001
            return
        # (column, historical literal, kinds it applies to or None for all)
        plan = [
            ("warn_pct", "80", None), ("crit_pct", "95", None),
            ("warn_ms", "2000", None), ("tls_warn_days", "21", None),
            ("stale_after_h", "6", None),
            ("warn_num", "0", "NOT IN ('licence','tokens')"),
            ("crit_num", "0", "NOT IN ('licence','tokens')"),
            ("warn_num", "80", "IN ('licence','tokens')"),
            ("crit_num", "95", "IN ('licence','tokens')"),
        ]
        blanked = 0
        for col, lit, kinds in plan:
            try:
                sql = ("UPDATE monitor_probe SET %s = NULL WHERE %s = %s"
                       % (col, col, lit))
                if kinds:
                    sql += " AND kind %s" % kinds
                res = _db.session.execute(text(sql))
                blanked += int(res.rowcount or 0)
                _db.session.commit()
            except Exception:  # noqa: BLE001 -- never block boot on a migration
                _db.session.rollback()
        try:
            AppSetting.set(MARK, "1")
            _db.session.commit()
            app.logger.info("thresholds: %d probe threshold(s) handed back to "
                            "scope inheritance", blanked)
        except Exception:  # noqa: BLE001
            _db.session.rollback()

    def _ensure_indexes():
        """Create covering indexes on foreign-key columns that lack one.

        A FK with no index makes every join/lookup on it a sequential scan and
        makes the parent row's DELETE take a full-table lock scan — both bite as
        audit_log / change_history grow. ``CREATE INDEX IF NOT EXISTS`` is safe
        and idempotent on every boot (Postgres + SQLite)."""
        from sqlalchemy import inspect, text
        wanted = {
            'ix_audit_logs_user_id': ('audit_logs', 'user_id'),
            'ix_change_history_appliance_id': ('change_history', 'appliance_id'),
            'ix_bug_reports_resolved_by_id': ('bug_reports', 'resolved_by_id'),
            'ix_scheduled_action_run_started_at': ('scheduled_action_run', 'started_at'),
        }
        try:
            insp = inspect(db.engine)
            tables = set(insp.get_table_names())
            for ixname, (table, col) in wanted.items():
                if table not in tables:
                    continue
                cols = {c['name'] for c in insp.get_columns(table)}
                if col not in cols:
                    continue
                if any(i.get('name') == ixname for i in insp.get_indexes(table)):
                    continue        # steady state: no DDL (see _ensure_columns)
                db.session.execute(text(
                    f'CREATE INDEX IF NOT EXISTS {ixname} ON {table} ({col})'))
            db.session.commit()
        except Exception:  # noqa: BLE001 — never block boot on an index
            db.session.rollback()

    # -- database & seed --------------------------------------------------
    # Skippable so Alembic migration commands (and CI that manages its own
    # schema) can import the app without create_all racing the migration.
    # A ``flask db ...`` command skips it on its own (SA-0021): see
    # :func:`is_schema_command`.
    if not os.environ.get("FORTINET_SKIP_DB_BOOTSTRAP") and not is_schema_command():
        with app.app_context():
            # Imported for its side effect: db.create_all() only creates tables
            # whose model class has been imported.
            from .. import models_theme  # noqa: F401
            from .. import models_analytics  # noqa: F401
            from .. import models_sot  # noqa: F401
            # Factory catalog (predefined WPPs per firmware + API). Without
            # this import create_all() never makes ``factory_catalog`` and
            # the deep pass quietly walks every predefined profile forever.
            from .. import models_factory  # noqa: F401
            # Ledger of corroborated object disappearances. Without this
            # import create_all() never makes ``object_absences`` and the
            # first sweep after an upgrade 500s on a table the model says
            # exists.
            from .. import models_lifecycle  # noqa: F401
            from .. import models_metrics  # noqa: F401
            from .. import models_trust  # noqa: F401
            # Provisioning tables (hypervisor targets + run state machine).
            # Imported for its side effect: without this the models are dead
            # code, create_all() never makes the tables, and the feature 500s
            # the first time an operator opens it.
            from .. import models_provision  # noqa: F401
            # DNS/IPAM backends. Same reason as the line above: without this
            # import create_all() never makes ``dns_backends`` and every DNS
            # or IPAM operation refuses on a table the model says exists.
            from .. import models_dnsbackend  # noqa: F401
            from .. import models_advisor  # noqa: F401
            # Web Server Manager (credentials, audit, scripts, schedules):
            # without this import create_all() never makes the wsm_* tables.
            from .. import models_wsm  # noqa: F401
            # FORGE signature imports (services.forge_packages): without this
            # import create_all() never makes ``forge_imports``.
            from .. import models_forge  # noqa: F401
            # Signatures of the FortiGates and FortiADCs (services.ips_catalog): without this
            # import create_all() never makes ``ips_devices`` / ``ips_signatures``.
            from .. import models_ips  # noqa: F401
            # Monitoring > Service checks (2026-11-17): without this import
            # create_all() never makes service_checks / service_check_results.
            from .. import models_service_checks  # noqa: F401
            # Operations > Incidents (SAT-INC-): without this import
            # create_all() never makes the op_incident* tables.
            from .. import models_incidents  # noqa: F401
            # Monitor-only windows and the changes of each snapshot: without
            # this import create_all() never makes monitor_window /
            # device_change and "Monitor only" cannot store its end time.
            from .. import models_emergency  # noqa: F401
            # Restore drills, change checks, days without changes, expiries,
            # clock and logs (services of the same names).
            from .. import models_prevent  # noqa: F401
            # Service owners and their requests: without this import
            # create_all() never makes the service_* tables.
            from .. import models_service_owners  # noqa: F401
            # Settings › System › Errors and Session analysis: without this
            # import create_all() never makes error_events / session_*.
            from .. import models_support  # noqa: F401
            # Diagram Studio (folders, diagrams, versions, imports, symbol
            # libraries): without this import create_all() never makes the
            # diagram_* tables and the first open of /diagram-studio/ 500s.
            from .. import models_diagrams  # noqa: F401
            # Path Diagnostics saved reports: without this import
            # create_all() never makes ``path_diag_reports``.
            from .. import models_pathdiag  # noqa: F401
            # Translation catalogue + the ledger of what producing
            # it cost. Without this import create_all() never makes
            # the tables and the first save 500s.
            from .. import models_i18n  # noqa: F401
            from .. import models_cr_types  # noqa: F401
            # Triggers + event automations (the orchestrator). Without
            # this import create_all() never makes the four tables and
            # every alert evaluation that looks for a trigger errors.
            from .. import models_triggers  # noqa: F401
            # Bookmarks panel (bookmarks + per-user placement/favourites).
            # Without this import create_all() never makes the tables and
            # the first render of the side panel 500s.
            from .. import models_bookmarks  # noqa: F401
            # Diagnostic batteries (per-ADOM pick) + per-build discovery
            # catalogs. Without this import create_all() never makes the
            # tables and the first open of Administrator → Diagnostic
            # Battery 500s.
            from .. import models_diag  # noqa: F401
            # WAF artifact store index (the bytes FortiWeb will not give
            # back). Without this import create_all() never makes the
            # table and the first clone of a file-backed object 500s.
            from .. import models_artifacts  # noqa: F401
            # The derived policy→artifact index that makes a migration
            # answerable before a destination is chosen. Without this
            # import create_all() never makes the two tables and the
            # first render of /artifacts/inventory 500s.
            from .. import models_artifact_refs  # noqa: F401
            # SATOM Sentinel — security correlation, incidents, response
            # policy and the local vulnerability mirror. Without this import
            # create_all() never makes the tables and the first render of
            # /sentinel 500s.
            from .. import models_sentinel  # noqa: F401
            # Carve-out identity (fleet library) and the append-only version
            # history behind rollback/restore. Without this import
            # create_all() never makes the tables and the first save on
            # /exceptions 500s on a table the model says exists.
            from .. import models_exceptions  # noqa: F401
            # Who a device IS and who it WAS — the record that outlives
            # de-registration, because everything else hanging off
            # appliances.id is ON DELETE CASCADE. Without this import
            # create_all() never makes device_identity and every page that
            # names the owner of an old backup 500s.
            from .. import models_identity  # noqa: F401
            # API library (versioned evidence of what each build serves).
            # Without this import create_all() never makes the api_lib_*
            # tables and the first backfill 500s.
            from .. import models_apilib  # noqa: F401
            # Knowledge from signed packs (signature metadata). Without this
            # import create_all() never makes knowledge_signature_meta and the
            # first signature-meta import fails on a missing table.
            from .. import models_knowledge  # noqa: F401
            # The local signature index (snapshots read from the signature
            # source device). Without this import create_all() never makes the
            # signature_* tables and the first collection fails on them.
            from .. import models_signatures  # noqa: F401
            # Template <-> device bindings. Without this import create_all()
            # never makes template_bindings and the template lock, the apply
            # and the upgrade pre-flight fail on the first lookup.
            from .. import models_tpl_binding  # noqa: F401
            # Operations > Automation > Mass Deploy history + the rollout
            # scope of a template family (services.template_bindings).
            from .. import models_mass_deploy  # noqa: F401
            # Factory capacity limits from the packs (services.capacity).
            # Without this import create_all() never makes capacity_factory and
            # the first capacity-limits import fails on a missing table.
            from .. import models_capacity  # noqa: F401
            # Fleet -> Architecture drawings. Without this import create_all()
            # never makes arch_diagrams and the page fails on its first query.
            from .. import models_netarch  # noqa: F401
            # Troubleshooting -> HTTP Observatory scan history and applied
            # fixes. Without this import create_all() never makes
            # observatory_scans / observatory_fixes and the first scan (or
            # the first fix's revert record) fails to store.
            from .. import models_observatory  # noqa: F401
            # Administrator > Security > Device accounts. Without this import
            # create_all() never makes device_accounts / device_admins.
            from .. import models_device_accounts  # noqa: F401
            # Shift handover, retiring a device, failover drill: without this
            # import create_all() never makes their three tables.
            from .. import models_daily  # noqa: F401
            # Operations -> Wiki. Without this import create_all() never
            # makes the wiki_* tables and the first article fails to store.
            from .. import models_wiki  # noqa: F401
            # Administrator > Studio > Python Studio: data stores, connections,
            # apps and their runs, user groups. Without this import
            # create_all() never makes the studio_* tables.
            from .. import models_studio  # noqa: F401
            # Sentinel's two collectors (http_status, infra) join the
            # fleet collection registry here so the scheduler sidecar — which
            # never imports a view — provisions and runs them like any other.
            try:
                from ..services.sentinel import collectors as _sn_collectors
                _sn_collectors.register()
            except Exception:  # noqa: BLE001 — never block app start on this
                logging.getLogger(__name__).warning(
                    "Sentinel collectors could not be registered", exc_info=True)
            # One worker at a time from here to the log settings: the four
            # gunicorn workers boot in parallel and raced each other on a new
            # table's CREATE TABLE (see app/boot_lock.py).
            from .. import boot_lock as _boot_lock
            # End any transaction an earlier boot step left open: a worker
            # WAITING here must not hold table locks the lock holder's
            # ALTER TABLE needs.
            try:
                db.session.commit()
            except Exception:  # noqa: BLE001
                db.session.rollback()
            _boot_held = _boot_lock.acquire(db.engine)
            db.create_all()
            _ensure_columns()
            # After the additive pass: a column that already existed may be
            # narrower than the model now declares (see _ensure_widths).
            _ensure_widths()
            _relax_probe_thresholds()
            _ensure_indexes()
            # [SATOM-CONSOLE-RO-ROLE] Keep the database console's read-only
            # role in step with the schema just created/extended: SELECT on
            # every table except the credential ones. Postgres only, no DDL in
            # steady state, never fatal -- a console that cannot switch roles
            # refuses queries, it does not block the boot.
            try:
                from ..services import dbintrospect as _dbi
                _cr = _dbi.ensure_console_role()
                if not _cr.get("ok"):
                    app.logger.warning(
                        'database console role %s not ready (the console will '
                        'refuse queries): %s', _dbi.CONSOLE_ROLE,
                        _cr.get("detail"))
                elif _cr.get("created") or _cr.get("granted") or _cr.get("revoked"):
                    app.logger.info(
                        'database console role %s synced: created=%s granted=%s '
                        'revoked=%s', _dbi.CONSOLE_ROLE, _cr.get("created"),
                        _cr.get("granted")[:20], _cr.get("revoked")[:20])
            except Exception:  # noqa: BLE001 - never block boot on this
                app.logger.warning('database console role sync skipped',
                                   exc_info=True)
            _seed_profiles()
            _seed_admin()
            _assign_missing_profiles()
            _seed_registry()
            _seed_acme_providers()
            # One-shot: fold the old ``dnsrecords.*`` AppSetting singleton
            # into a dns_backends row. Idempotent, guarded by its own flag,
            # and never fatal — a boot that cannot migrate must still serve
            # the page where the operator can configure it by hand.
            try:
                from ..services.dns_providers import store as _dnsb_store
                _dnsb_store.migrate_singleton()
            except Exception:  # noqa: BLE001
                app.logger.warning('DNS backend migration skipped',
                                   exc_info=True)
            # Line profiles once saved from the Global menu were filed under
            # 'global' and never read by the wizard; move them to FortiWeb.
            try:
                from ..services import line_profiles as _lp
                _lp.adopt_global_profiles()
            except Exception:  # noqa: BLE001 - never block boot on this
                db.session.rollback()
                app.logger.warning('line profile re-filing skipped',
                                   exc_info=True)
            # A stored allowlist from before the feature was removed is no
            # longer enforced. Say so once, loudly: an install that relied on
            # it just got wider and silence would be the only warning.
            try:
                from ..services import settings_store as _ss
                _stale = _ss.stale_allowed_users()
                if _stale:
                    app.logger.warning(
                        'ACCESS: %d stored allowed-user(s) (%s) are NO LONGER '
                        'ENFORCED - the per-username allowlist was removed. '
                        'Use profiles / the directory group filter instead; '
                        'clear the leftover list in Settings -> Access Control.',
                        len(_stale), ', '.join(_stale[:10]))
            except Exception:  # noqa: BLE001 - a notice must never block boot
                pass
            _seed_adoms()
            _seed_themes()
            _seed_analytics_boards()
            _seed_capacity()
            if not app.config.get("TESTING"):
                _seed_reports()
                _seed_cr_types()
            # Settings -> General -> Log Levels / Log Format, applied to the
            # application log file at boot (and again on every save).
            from ..errors import apply_log_settings
            apply_log_settings()
            # Settings -> Capacity & load: the saved limits this process runs
            # with (jobs at once, calls per appliance...). Before any job starts.
            try:
                from ..services import load_budget as _load_budget
                _applied = _load_budget.apply()
                if _applied:
                    app.logger.info("capacity limits from settings: %s", _applied)
            except Exception:  # noqa: BLE001 -- .env values stay in force
                app.logger.exception("capacity limits could not be applied")
            _boot_lock.release(_boot_held)

    # -- orphaned background jobs ------------------------------------------
    # A restart kills job worker threads without touching their state files,
    # leaving forever-"running" ghosts in the Job Manager. Sweep them to a
    # terminal error at boot (idempotent; any booting worker may run it).
    if not app.config.get("TESTING"):
        try:
            from ..services import jobs as _jobsvc
            swept = _jobsvc.sweep_orphans()
            if swept:
                app.logger.warning("swept %d orphaned background job(s): %s",
                                   len(swept), [j["id"] for j in swept])
        except Exception:  # noqa: BLE001 — never block boot on housekeeping
            app.logger.exception("orphaned-job sweep failed")
        # The rediscovery sweep keeps its own progress FILE (it predates the
        # job ledger), so the sweep above cannot see it: a restart left every
        # in-flight sweep reading "running" forever -- appliance 4 sat at 71 %
        # from 2026-07-03 to 2026-09-15 because nothing ever corrected the file.
        # Same pid/host rules, and the peer's files (pulled here every 5 min by
        # satom-ha-datasync) are never judged.
        try:
            from ..services import rediscovery as _redisc
            stale = _redisc.reconcile_stale_runs()
            if stale:
                app.logger.warning(
                    "marked %d interrupted rediscovery sweep(s): %s", len(stale),
                    [s.get("appliance") for s in stale])
        except Exception:  # noqa: BLE001 — never block boot on housekeeping
            app.logger.exception("stale rediscovery reconcile failed")
        # hostguard: a reboot empties /run and the kernel's nftables table
        # with it. When the runner has not reported since boot, publish the
        # managed servers once so satom-hostguard.path reloads the drop rules
        # (services/hostguard.py). A no-op when it already ran.
        try:
            from ..services import hostguard as _hg
            with app.app_context():
                _hg.boot_publish()
        except Exception:  # noqa: BLE001 — never block boot on housekeeping
            app.logger.exception("hostguard boot publish failed")
        # Web hosts: a node whose server connections were trusted before the
        # certificate expiry check existed gets it now; ensure_scheduled never
        # touches a row that exists (an administrator's edits stay).
        try:
            from ..services import webhost_certs as _whc
            with app.app_context():
                if _whc.connections():
                    _whc.ensure_scheduled()
        except Exception:  # noqa: BLE001 — never block boot on housekeeping
            app.logger.exception("web host certificate check seed failed")
        # Server health (Web Server Manager): a node with managed servers gets
        # the every-minute reading; ensure_scheduled never touches a row that
        # exists. Each server's own Health > Settings decides how, or off.
        try:
            from ..services import server_health as _sh
            from ..services import wsm as _wsm_h
            with app.app_context():
                # no module_active() here: at boot the ADOM registry may still
                # be its fallback (no Linux ADOM) -- run_due() checks it per run
                if _wsm_h.servers():
                    _sh.ensure_scheduled()
        except Exception:  # noqa: BLE001 — never block boot on housekeeping
            app.logger.exception("server health seed failed")
        # The automation behind every device's "Scheduled backup" checkbox.
        try:
            from ..services import device_backup_sched as _dbs
            with app.app_context():
                _dbs.ensure_scheduled()
        except Exception:  # noqa: BLE001 — never block boot on housekeeping
            app.logger.exception("device backup automation seed failed")
        # Backfill the per-BUILD snapshot archive. Until 2026-09-16 a sweep
        # wrote one file per appliance and overwrote it every run, so the first
        # sweep after a firmware upgrade DESTROYED the evidence backing the
        # previous version — silently, because nothing compares the two. This
        # is additive and idempotent: it never deletes and never overwrites a
        # version's own file with a different version's.
        try:
            from ..services import rediscovery as _redisc2
            filed = _redisc2.migrate_version_archive()
            if filed:
                app.logger.info(
                    "filed %d sweep snapshot(s) under their firmware version: %s",
                    len(filed), ["%s@%s" % (f.get("device"), f.get("version"))
                                 for f in filed])
        except Exception:  # noqa: BLE001 — never block boot on housekeeping
            app.logger.exception("version archive backfill failed")
