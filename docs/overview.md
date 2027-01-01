# SATOM — Project Overview & Operational Rules

> The web platform for managing **FortiWeb** appliances over their REST API and
> SSH/CLI. This is the authoritative in-app overview: what the app is, where it
> runs, how it's deployed, its security posture, and the rules the team follows
> when operating it.

---

## 1. What it is

A Flask application that administers a fleet of FortiWeb appliances:

- **Server Policy** editor (the listener → pool → WAF binding), **Server
  Objects**, and a full **Web Protection Profile** (WAF) editor mirroring the
  FortiWeb 7.6 GUI.
- **Exceptions & signature carve-outs** authored as desired-state and injected to
  the box on demand.
- **Service Diagram** (network-design diagram), **Analysis**
  (FortiView + packet capture), **Backups**, **Diagnose Log Collection**, **Rediscovery**,
  **Policy Inspector**, **Firmware upgrade** runbooks, **Change Requests**, and
  **Scheduled Actions**.
- **Registry**: a versioned catalog of REST endpoints (Postgres-backed) that
  decouples the app from firmware-specific URLs.
- **Other product workspaces** beside FortiWeb: [FortiADC](fortiadc.md),
  [FortiAuthenticator](fortiauthenticator.md), FortiAnalyzer, and since 3.0 a
  [FortiGate](fortigate.md) workspace: read live, with dry-run-first object
  edits on its measured pages and API console (user guide §17).
- **Vendor knowledge from signed packs** (3.0): release notes, upgrade paths and
  the API knowledge of builds no local appliance runs arrive as signed API and
  knowledge packs ([API library](api-library.md) §12,
  [Upgrading to 3.0](upgrading-to-3.0.md)); SATOM never crawls vendor sites.

It is **DB-first**: pages read a local cache of each device's configuration
(populated by rediscovery / deep capture) so the UI stays fast and usable even
when appliances are slow, unreachable, or license-locked. Live device reads are
the explicit "refresh" escape hatch.

## 2. Architecture

![SATOM runtime architecture: processes, queues and stores of one installation](img/architecture-runtime.svg)

- **Request path:** browser or API v1 client → nginx on the node (TLS on 443
  and 8443, `proxy_set_header Host $http_host`) → gunicorn (`satom.service`,
  gthread, 4 workers × 8 threads, bound to `127.0.0.1:8000` and never exposed
  directly) → the Flask app (`app/`). Stores: PostgreSQL 15 (configuration,
  registry, jobs, the Source of Truth index), Redis (rate limits and cache,
  loopback), VictoriaMetrics (metrics, loopback only), and `data/`
  (content-addressed SoT objects, reports, backups, request queues).
- **The background processes run the same code base:** `satom-scheduler` (its
  own app instance: scheduled actions, jobs, leases; it fires on the primary),
  `satom-reconciler` (git-driven convergence and staged self-update), and
  three timers: the Sentinel responder (every minute), the alert engine (every
  15 minutes) and the node-certificate renewal (daily).
- **Privilege separation:** the web worker never runs privileged work. It
  writes a request into a queue under `data/`, and a systemd `.path` unit
  starts the runner: the updater (privileged), the Script Library runner and
  the Diagram Studio recogniser (unprivileged, no database access), the
  integration hooks (unprivileged) and hostguard.
- **HA:** the standby node is a streaming PostgreSQL replica; it pulls `data/`
  every 5 minutes and its reconciler fetches the primary's git. Each node
  keeps its own metrics store.

### 2.1 Code map

![SATOM code layers and the measured import links between them](img/architecture-code-layers.svg)

- **Layers:** `views/`, `api_v1/` and `api/` (presentation, 119 blueprints) →
  `services/` (business logic) → `clients/` (REST and SSH), `registry/` and
  `models*.py` → core (`extensions`, `config`, `rbac`, `permissions`, …). The
  intended direction is downward. Measured on 4.17.0: 787 modules and 6,497
  import links, **72 % of them inside functions** (deferred imports). The red
  links in the figure point upward, against the layering (for example
  core → services 48, models → services 19, services → presentation 19).
- **Cycles:** at import time the only cycles are the package ↔ sub-module
  ones of `api_v1`, `api`, `auth` and the Advisor views. Counting the deferred
  imports too, 365 modules (46 %) can reach each other: the layering is a
  convention that deferred imports keep, not a boundary that anything
  enforces.
- **`services/` holds 76 % of the Python code** (492 modules, about 250,000
  lines), mostly as flat files. The domain map groups them by filename prefix
  into the NAF vocabulary of the list below (the grouping is editorial; every
  count is measured):

![SATOM services grouped into domains, with their most-used modules](img/architecture-code-domains.svg)

- **How everything is linked:** the dependency structure matrix counts, for
  every pair of blocks, the import links from the row to the column. Reading a
  row tells you what a block needs; reading a column tells you who breaks when
  it changes.

![SATOM dependency structure matrix](img/architecture-code-dsm.svg)

- **Most-depended-on modules** (import links pointing at them): `models` 664,
  `extensions` 394, `services.audit` 186, `services.product_scope` 135,
  `services.settings_store` 120, `auth.decorators` 104.
- The figures are generated from the code by `scripts/architecture/` (see its
  README). Regenerate them when the structure changes, then republish the
  manual (`python3 deploy/gen_site_docs.py`).

### 2.2 How the parts work

- **Background jobs** (`services/jobs.py`): fleet-wide/long operations (backups,
  deep capture, bulk applies, firmware) run as jobs with pause/resume/stop,
  visible in **Global → Jobs**. A boot-time sweep terminates orphaned jobs left
  by a restart.
- **Registry** is the reason the app survives firmware changes: adapting to a new
  firmware is a **data** edit (a registry row), not code.
- **In NAF Framework terms** (the Network Automation Forum's vendor-neutral
  reference model, see [naf-alignment.md](naf-alignment.md)): the device cache
  and configuration history are *Observability*; templates and baselines are
  *Intent*; device sync, deep capture and metrics collection are the
  *Collector*; the REST and CLI write paths are the *Executor*; Processes,
  Scheduled Actions and Change Requests are the *Orchestrator*; the console,
  the CLI and API v1 are *Presentation*. The names differ, the blocks do not.

## 3. Deployment

- **Host:** hypervisor06 (192.0.2.34), **LXC 248**, `/opt/satom`. Container IP
  `192.0.2.248`. Reach: `ssh root@192.0.2.34 "pct exec 248 -- <cmd>"`.
- **Service:** after a code or template change run `satom execute restart-all`
  (on the primary it first runs `flask db upgrade` when the schema is behind,
  then restarts web, scheduler and reconciler in order, reloads nginx and
  checks `/healthz`). Never restart only `satom.service`: the scheduler
  (`satom-scheduler.service`) runs its own copy of the app and would keep the
  old code.
- **Runs as** the unprivileged `satom` user; hardened systemd unit
  (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`).
- **Config/secrets:** `EnvironmentFile=/opt/satom/.env` holds
  `SECRET_KEY`, `FERNET_KEY`, the DB URL, `RATELIMIT_STORAGE_URI`,
  `TRUSTED_PROXIES`. `.env` is git-ignored and `root:satom 640`.
- **Backups:** nightly `pg_dump` → `/var/backups/satom-db` (14-day retention).
- **Tests:** never run on this node. Targeted runs go to the separate
  satom-audit service (`satom-audit-run tests/test_x.py`); the full suite runs
  there nightly against `main` (the internal testing guide, `docs/testing-guide.md`).

## 4. Security posture

- **Auth:** local accounts (scrypt-hashed) via Flask-Login, optional TOTP 2FA and
  LDAP/RADIUS directory auth. Per-account lockout: 10 failed logins → 15-min lock.
- **RBAC:** role/permission model; the whole **Settings** area is admin-only
  (`user_manage`). Write actions require `CONFIG_WRITE` + unlock.
- **CSRF:** Flask-WTF on all forms; the global fetch wrapper injects the token for
  XHR. Self-healing on a stale token.
- **CSP:** nonce-based; `script-src-attr 'none'` (no inline handlers). New inline
  `<script>`/`<style>` **must** carry `nonce="{{ csp_nonce }}"`.
- **Network:** nftables inside the LXC — `:8000` only from the edge (192.0.2.40),
  `:22` from LAN. TLS to appliances is explicit per device (`verify_ssl`).
- **Secrets never touch git or disk in the clear.** Appliance passwords are
  Fernet-encrypted in the DB; the key lives only in `.env` (`FERNET_KEY`), and
  it must be the same for every process and on both HA nodes. In production
  (`FLASK_ENV=production`) the web app, the scheduler and the reconciler
  **refuse to start** without it: the process exits with
  `RuntimeError: FERNET_KEY is not set (process: …)` in its journal. A key
  generated in memory would be different in every gunicorn worker, the
  scheduler and the reconciler, and new after every restart, so a credential
  saved by one process could not be read by another or after a restart. Only
  `FORTINET_ALLOW_EPHEMERAL_KEY=1` lets a production process start on such a
  temporary key, with a WARNING once per process; use it only on a throwaway
  node. In development and testing the app starts on a temporary key and logs
  a WARNING. `SECRET_KEY` (sessions, CSRF tokens, password-reset links, 2FA
  recovery tokens) follows the same rule with its own switch: production
  refuses to start without it (`RuntimeError: SECRET_KEY is not set
  (process: …)`), because a temporary key per worker would reject what the
  other workers signed and log users out at every restart.
  `FORTINET_ALLOW_EPHEMERAL_SECRET_KEY=1` starts a throwaway node on one, with
  a WARNING; `FORTINET_ALLOW_EPHEMERAL_KEY` does not cover it. `satom` CLI
  commands load `.env` themselves and use the real keys;
  `satom diagnose config` reports a missing or malformed key.
- **Production checklist:** rotate the seeded `admin` password on first login;
  keep `FERNET_KEY` backed up (losing it loses every stored device credential).

## 5. Operational rules (the team's conventions)

The product decisions behind these (device writes, visibility of every field,
Settings vs Operations, plugins) are in [Product rules](product-rules.md); the
visual rules in [Design system](design-system.md).

1. **English-only** user-facing text, comments, and logs.
2. **No secrets on disk or in git** — only the `.env`/keyring holds passwords and
   tokens; the DB stores encrypted credentials, never plaintext.
3. **REST-first; SSH only where the API can't reach** (troubleshooting reads, and
   uploading certificate *key material*, which REST can't carry).
4. **DB-first reads, live is opt-in.** Day-to-day browsing uses the local cache so
   the appliances aren't hammered; "refresh/live" is the explicit escape hatch.
5. **Fleet writes are never blind.** Anything touching many devices goes through a
   preview (dry-run) → canary → apply pipeline as a background job; each write
   snapshots + audits.
6. **Appliances show the hostname only** in lists/combos; host/port/classification
   go to the tooltip.
7. **Every write is audited** — snapshot before, audit row, and before/after
   change history. The device stays the source of truth.
8. **Restart only when required.** A restart is needed for Python/template/env
   changes; data-only or static-asset changes don't need one.
9. **CSP discipline** — no `on*=` inline handlers; nonce every inline
   `<script>`/`<style>`; JS-generated markup emits no handler attributes.

## 6. Where things live (map)

| Concern | Location |
|---|---|
| App factory, security headers, gates | `app/__init__.py`, `app/factory/` |
| Blueprints (one per feature area) | `app/views/*.py`, `app/api/` |
| Business logic | `app/services/*.py` |
| REST / SSH clients | `app/clients/` |
| Endpoint registry (DB + baseline seed) | `app/registry/`, `app/registry/baselines/`, `app/services/api_baseline.py` |
| Templates / styles | `app/templates/`, `app/static/css/fortiweb.css` |
| Background jobs | `app/services/jobs.py`, Global → Jobs |
| This documentation | `docs/*.md` → the **Documentation** sidebar link |

## 7. Reference docs

The **Documentation** section also carries the deep field-level references:
Server Policy, Web Protection Profile, WPP Exceptions & Signatures, Release Notes,
the Source-of-Truth spec, and the Installation guide. Keep them current in the
same change that alters the behaviour they describe.

Two of them are operational rather than field-level and are read before touching
anything destructive:

* `docs/safeguards.md` — **every protection in one page**: what it prevents, where
  it lives and how to verify it is armed. Any new guard belongs in that catalog in
  the same commit that introduces it; a protection nobody can find is a protection
  nobody trusts.
* `docs/privilege-model.md` — which account runs what, the sudo allowlist, the
  privileged-runner boundary and the trust between HA nodes.
