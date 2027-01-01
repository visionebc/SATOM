# SATOM — Engineering Manual

> **Audience:** developers extending the codebase and platform engineers
> operating a deployment. Companion documents: field-level object references
> ([server_policy.md](server_policy.md),
> [web_protection_profile.md](web_protection_profile.md),
> [wpp_exceptions.md](wpp_exceptions.md)), the device-cache contract
> ([source-of-truth-spec.md](source-of-truth-spec.md)), the install runbook
> ([INSTALL.md](INSTALL.md)) and the API reference ([api_v1.md](api_v1.md)).

---

## Table of contents

1. [System architecture](#1-system-architecture)
2. [Runtime & deployment](#2-runtime--deployment)
3. [Products (ADOMs) and request scoping](#3-products-adoms-and-request-scoping)
4. [Data layer](#4-data-layer)
5. [The endpoint registry](#5-the-endpoint-registry)
6. [Device clients](#6-device-clients)
7. [Service layer map](#7-service-layer-map)
8. [Security engineering](#8-security-engineering)
9. [Frontend architecture](#9-frontend-architecture)
10. [Testing](#10-testing)
11. [Background jobs framework](#11-background-jobs-framework)
12. [Extending the app](#12-extending-the-app)
13. [Conventions & hard-won gotchas](#13-conventions--hard-won-gotchas)

---

## 1. System architecture

```
app/__init__.py      create_app(): config, extensions, blueprint registry,
                     seeds, legacy-URL WSGI shim
app/factory/*.py     the parts of create_app(), one register(app) each, called
                     in order: gates (product, access, device), template_env,
                     security (CSRF, CSP, headers), health probes, CLI
                     commands, database (_ensure_columns(), migrations on
                     boot, seeds, jobs orphan sweep)
app/views/*.py       ~60 blueprints — thin HTTP handlers (params → service
                     call → template/JSON). No business logic here.
app/services/*.py    ~80 modules — ALL business logic. No Flask request
                     context assumed (workers import these too).
app/clients/         REST clients (fortiweb.py, fortiadc.py, base.py) +
                     client_for(appliance) platform factory.
app/registry/        endpoint catalog: loader.py (DB-first + YAML fallback),
                     data specs (WAF kinds, help overlays).
app/models*.py       SQLAlchemy models, one file per domain — including
                     models_dnsbackend.py, the DNS/IPAM backend
                     registry. Postgres in production.
app/api_v1/          the public token API (separate auth path, JSON-only).
app/templates|static Jinja + Turbo Drive + CSP-safe vanilla JS.
```

**Dependency direction:** `views → services → {clients, registry, models}`.
Keep it acyclic; services must stay importable without a request context —
the background-job workers and the scheduler sidecar run them headless.

**The same layers in NAF Framework terms.** SATOM is mapped to the Network
Automation Forum's reference model (six functional blocks around the
infrastructure; [naf-alignment.md](naf-alignment.md) has the source, the
pinned commit and the conformance matrix). `clients/` and the read side of
the device services are the *Collector*; the write side (`cli_writer`,
`fortiweb_ops`, provisioning) is the *Executor*; the device cache, the
configuration history and the time-series store are *Observability* (what
SATOM calls its "source of truth"); templates, baselines and bindings are
*Intent*; the Process engine, Scheduled Actions and Change Requests are the
*Orchestrator*; `views/`, `api_v1/` and the CLI are *Presentation*.

**Design pillars:**

- **DB-first reads** (`services/read_layer.py`): pages render from the local
  device cache; live device I/O is explicit (refresh buttons, saves).
- **Dry-run-first writes** (`services/fortiweb_ops.py`): every device
  mutation previews a computed diff, then applies with snapshot + audit +
  change-history.
- **Registry-resolved URLs:** nothing hardcodes a REST path; callers resolve
  logical names per product/API version (§5).
- **Fail-closed on partial knowledge:** e.g. certificate removal refuses when
  bindings can't be verified; sync aborts rather than overwrite the cache
  with an empty snapshot.

## 2. Runtime & deployment

- **Process model:** gunicorn `4 workers × 8 gthread threads` binding
  `0.0.0.0:8000`, fronted by an edge nginx (TLS, gzip, `/static/` proxy
  cache). No app-side HTTP cache.
- **Systemd:** the main unit runs as the unprivileged `satom` user with
  `NoNewPrivileges`, `ProtectSystem=strict` (+ explicit `ReadWritePaths`),
  `PrivateTmp`. A **scheduler sidecar** unit fires due scheduled actions.
- **PostgreSQL** is the source of truth (`SQLALCHEMY_DATABASE_URI` in `.env`);
  `pool_pre_ping` + `pool_recycle=1800`. Nightly `pg_dump` via cron; the
  in-app System Backup bundles dump + reports tree with a verified restore.
- **Redis** (local) backs Flask-Limiter (`RATELIMIT_STORAGE_URI`) and the
  shared JSON cache (`services/cache.py`, key prefix `fmcache:*`, in-process
  fallback with backoff). Note: Flask-Limiter 3.x ignores the legacy
  `RATELIMIT_STORAGE_URL` name — use `..._URI`.
- **Secrets:** `.env` (mode 640, gitignored) holds `SECRET_KEY`, `FERNET_KEY`
  and the DB URL. `FERNET_KEY` encrypts appliance passwords at rest and is
  the **one non-regenerable secret** — losing/rotating it orphans every
  stored device credential. `install.sh` never regenerates an existing one.
  In production the web app, the scheduler and the reconciler refuse to start
  without it (`app.config.enforce_fernet_key`); `FORTINET_ALLOW_EPHEMERAL_KEY=1`
  starts a throwaway node on a per-process temporary key with a WARNING, and
  development/testing warn once. `SECRET_KEY` has the same gate
  (`app.config.enforce_secret_key`, own switch
  `FORTINET_ALLOW_EPHEMERAL_SECRET_KEY=1`); `enforce_startup_keys()` runs both
  and is what `create_app()`, the scheduler and the reconciler call. Never
  add a code path that encrypts before `create_app()` or `services.encryption`
  has run that check, nor a new long-running entry point that skips
  `enforce_startup_keys()`.
- **Install / upgrade:** `scripts/install.sh` (idempotent; online or
  `--offline` from a wheelhouse built by `build_offline_bundle.sh`);
  `flask db upgrade` runs on every install. Boot-time `_ensure_columns()`
  additionally backfills additive columns so hot deploys don't need a manual
  migration for simple `ADD COLUMN` cases.
- **Restart after code/template changes:** gunicorn caches Jinja; static JS
  does not need a restart (`asset()` appends `?v=<mtime>`).
- **Concurrency protection for devices:** a per-`host:port` semaphore in
  `clients/base.py` caps concurrent requests per appliance (default 4,
  `FORTINET_HOST_CONCURRENCY`) so 4×8 gunicorn + sidecar can't flood a
  management plane. Connect timeout is capped at 10s.
- **Rediscovery reads in parallel, on one connection pool:** the endpoint
  sweep and the deep pass keep `SATOM_REDISCOVERY_WORKERS` reads in flight
  (default 3, capped by the semaphore above) inside `BaseClient.keep_alive()`.
  The deep pass walks WPPs first through a per-sweep read memo
  (`deep_capture._MemoReader`), and the CLI capture runs alongside it.
  Every other caller of `deep_sections` keeps the serial walk.
- **Predefined WPPs come from the factory catalog** (`services/factory_catalog.py`,
  table `factory_catalog`): keyed by firmware version, build number and REST
  API version, read live from the appliance's status at the start of the deep
  pass. A predefined profile (`clone_scope.is_factory`) is REPLAYED through
  `_collect_node` with the appliance's own top-level listings and the scoped
  reads recorded at capture, and accepted only when the result hashes to the
  entry (identity = `sot_store.normalise` minus `q_ref`/`q_ref_string`).
  Re-read in full every `SATOM_FACTORY_REVERIFY_DAYS` (default 7); a walk with
  a failed read (`deep_capture.FlaggingClient` → `_MemoReader.failed`) is never
  stored; same top-level rows with a different tree → `ambiguous`, always read.
  `SATOM_FACTORY_CATALOG=0` switches it off. Every caller of
  `deep_snapshot_from_device` uses it (`factory_catalog=False` opts out).

### Two-node HA: where the code comes from

The pair is **primary + standby**, and the asymmetry is deliberate: the primary
is the only node where work is created, the standby only ever receives it.

```
   PRIMARY  ── code: the standby FETCHES ssh://<app-user>@<primary>/opt/satom ──▶  STANDBY
      │      ── data: satom-ha-datasync rsync of data/, every 5 min ──────────▶
      │
      └── push ──▶  dev remote  ──▶  documentation site  ──▶  sanitised public mirror
```

- **Code travels primary → standby directly.** The standby's `origin` is the
  primary's checkout over SSH, not the remote; the remote survives there as a
  second remote for fallback, and stays `origin` on any node that has no
  primary to follow. This is what makes "validated on both nodes *before* it
  reaches the remote" achievable at all — a standby that follows the remote
  cannot hold the code until after the push.
- **`origin` is reassigned, never merely added.**
  `app/services/self_update.py` fetches with the remote name **hardcoded**
  (`git fetch origin <branch>`), so a second remote called `primary` would
  exist and never be consulted: the reconciler would keep reporting
  `behind = 0` while looking somewhere else entirely.
- **Do not reuse the HA rsync key.** `satom-ha-datasync` authenticates to the
  primary **as root**; handing that key to the app user would turn a
  compromise of the standby's web worker into root on the primary. The git
  path gets its own keypair, authorised on the primary for the **app user**
  (which owns the checkout, so there is no `safe.directory` to work around)
  and pinned to one command:

  ```
  from="<standby>",restrict,command="git-upload-pack '/opt/satom'" ssh-ed25519 …
  ```

  Read-only, no shell, no forwarding. **Verify the read-only half on the
  primary, not on the client:** a rejected push still prints an optimistic
  `* [new branch] …` line locally — the proof is that the ref does not exist
  on the primary.
- **One keypair, two owners.** OpenSSH refuses a private key whose owner is
  not the running euid, and the two consumers run as different users: the
  reconciler as the app user, the privileged update runner as root. A single
  mode-`0640` copy fails for one of them. A `GIT_SSH` wrapper branches on euid
  and selects the copy owned by that user — two copies of one key, **one**
  line in `authorized_keys`.
- **The wiring survives updates:** the remote is repository-level
  configuration, and the update runner runs `git reset --hard` but never
  `git clean`.
- **Consequence to design around:** with the reconciler in AUTO the standby
  follows the primary's HEAD **continuously** (~60 s from commit to converged).
  The primary stops being a place to park a half-finished commit.
- **Data does not travel over git.** `satom-ha-datasync` rsyncs `data/`
  (live harvest, SoT and artifact blobs, the config-backup vault). Never rsync
  the checkout itself: it leaves the standby's worktree dirty and fights its
  own `reset --hard`.

The full ordered chain from a commit to the public site, and the gate that has
to be green at each hop, is [release-pipeline.md](release-pipeline.md).

## 3. Products (ADOMs) and request scoping

Three products share one app: `global` (`/`), `fortiweb` (`/web/…`),
`fortiadc` (`/adc/…`).

- **Blueprint registry:** FortiWeb-scoped blueprints are registered under the
  `/web` prefix; a WSGI shim rewrites legacy paths (`/workspace/…` →
  `/web/workspace/…`) without redirects so old links and tests keep working.
- **Effective product per request** (`g.product`, resolved in the gate):
  URL scope > `X-ADOM` header > `_adom` form field (urlencoded POSTs only) >
  session cookie. The session is only the default for new tabs; navigation
  never mutates it — only explicit switches do. Client side, each tab stores
  its ADOM in `sessionStorage` and stamps the header on every Turbo visit and
  fetch.
- **Data scoping** (`services/product_scope.py`): `stamp()` writes the
  product onto rows (jobs meta, audit, notifications, templates, baselines,
  scheduled actions); `scope_query()` / `visible_product()` filter reads.
  Rule: a fortiadc session sees only `fortiadc`; fortiweb sees everything
  except `fortiadc` (legacy unscoped rows are FortiWeb-era); global and
  headless workers see all.
- **Anti-drift guard:** `tests/test_product_separation.py` enforces import
  direction (ADC modules only import platform code; nothing outside a
  whitelist imports ADC modules) so a future physical split stays mechanical.

## 4. Data layer

**Management data** (SQLAlchemy models): users (scrypt hashes, lockout
columns, TOTP), appliances (Fernet-encrypted password property),
`AppSetting` key/value store (global keys by default; product-specific keys
carry a product prefix), templates/baselines, audit logs + change history,
config-backup vault (`ConfigBackup`), managed certificates + device
certificate inventory, API tokens (hashed), scheduled actions + runs, change
requests + events, bug reports, capacity limits, DB reports.

**Device cache** (the source-of-truth projection, see
[source-of-truth-spec.md](source-of-truth-spec.md)):

- `device_objects` — every object and sub-object of every device, flattened
  pre-order with parent self-FK, `layer ∈ {config, inventory, deep}`, plus an
  indexed scalar-field table for fleet-wide search.
- **Typed projections** — hot types denormalized into real tables
  (`device_server_policies`, `device_web_protection_profiles`,
  `device_server_pools`…) rebuilt on every ingest; they power typed queries
  and the ER diagram while everything else stays generic.
- `services/read_layer.py` — the read API: `read_objects`,
  `policy_full_cached` (reconstructs a policy's whole graph from the deep
  layer), freshness metadata for the `DB · X ago` badges.
- **Ingest paths:** `device_sync.py` (config sweep; aborts after 8
  consecutive device-level errors; **zero objects ⇒ error, cache kept**),
  `deep_capture.py` / `analysis_deep.py` (per-policy graphs), plus
  `reports/<device>/_config.json` as the human-readable, git-shareable twin.

## 5. The endpoint registry

The registry decouples the app from firmware-specific REST paths.

- **Storage:** Postgres table `registry_endpoints (product, api_version,
  name, urn, enabled, updated_by, updated_at)` — unique per
  (product, api_version, name). Four catalogs: FortiWeb (`v2.0`), FortiADC
  (`v1`), FortiAnalyzer (`jsonrpc`) and FortiAuthenticator (`v1`), seeded from
  each product's **endpoint baseline** (`app/services/api_baseline.py`,
  artifact `app/registry/baselines/<product>.json`, pinned to a firmware build,
  sealed with SHA-256). Boot reconciles the registry to the active baseline once
  per promotion; rows whose `updated_by` is not `seed`/`baseline:*` are an
  operator's and are never touched. The artifact is the fallback when the DB is
  unavailable (scripts without app context). The four `endpoints*.yaml` seeds
  are gone: never reintroduce a hand-written seed. See
  [api-library.md](api-library.md) §9.
- **Loader:** `app/registry/loader.py` — DB-first with a 60s per-process TTL
  cache; `resolve(name)` / `resolve_adc(name)` / `resolve_faz(name)` by
  logical name. After an edit the serving worker invalidates immediately;
  others converge ≤60s. Code that talks to ONE box resolves for that box's
  build: `resolve_for(product, name, appliance.fw_version)` /
  `registry_for(product, version)` (operator row, then the library's evidence
  of that exact build, then the registry; a name the build does not serve
  raises `EndpointNotServed`, a `KeyError`). The clients do it for you
  (`_resolve`, `FortiWebClient.resolve`). `get_all_endpoints()` is the FLEET
  view (registry plus names a live build still serves);
  `get_registry_endpoints()` is the pure registry. See
  [api-library.md](api-library.md) §9.8.
- **Editor:** the standalone Registry page was FUSED into the API console
  (2026-07-05); `/web/registry` and its section links redirect there. The
  write path (`registry.save` / `registry.toggle`, permission
  `registry_edit`) still lives on the registry blueprint and is reused by the
  console — one write path, no duplicate. Create/edit by modal,
  **soft-delete** (disable) with a restore panel; hard delete would just
  resurrect the row from the YAML seed on next boot. Fully audited.
- **One console per product:** `/web/api-explorer/` (FortiWeb, REST v2.0)
  · `/adc/api/` (FortiADC, REST, no version segment) · `/faz/api/`
  (FortiAnalyzer, JSON-RPC verbs over a single `POST /jsonrpc`). Each fuses
  its own catalog + a live console; `registry.execute_write` gates every
  mutating verb. Operator-facing reference: `docs/device-api.md`.
- **Drift guard:** a test fails the build if any URN in the dependency tree
  stops resolving against the registry.
- **WAF spec catalog:** `app/registry/data/waf_specs.json` (166 kinds —
  enums, refs, field order, `show_when` gating, value labels) plus
  `waf_help.json` (per-section help harvested from the vendor admin guide).
  These are **generated from the desktop project — never hand-edit**.

## 6. Device clients

`app/clients/base.py` — shared httpx transport: explicit TLS verify modes,
retries on transient failures, `httpx.Timeout(30, connect=10)`, per-host
semaphore.

**FortiWeb (`fortiweb.py`):**

- Auth: base64-encoded JSON credentials in the `Authorization` header on
  every request (stateless; the documented cookie session cannot write).
- Envelope: cmdb GET returns `{"results": [...]}` (single `?mkey=` →
  `{"results": {...}}`). Parse `j.get('results', j.get('data', []))`.
- **`list_with_error(path) -> (rows, error)`** is the important reader: it
  surfaces device-level rejections (HTTP ≥ 400, top-level or nested
  `errcode`, transport exceptions) instead of silently returning `[]`.
  Benign errcodes `-20001` (endpoint absent on this firmware) and `-3` (not
  found) still read as empty — the registry is a cross-firmware superset.
- Common errcodes: `-651` invalid value · `-56` empty required value ·
  `-7637` port in use · `-20010` **license lock** (whole API 423s) ·
  `errcode 10` CMDB save collision (auto-assigned ids carried into a POST —
  strip all hyphenated `*-id` and `index`).
- **Sub-table read scoping quirk:** read by-parent sub-tables via the logical
  endpoint with `?mkey=<parent>` — the path-style read *leaks the entire
  parent collection* when the sub-table is empty.

**FortiADC (`fortiadc.py`):**

- Login `POST /api/user/login` → Bearer token (+ login cookies). Envelope
  `{"payload": ...}` (array for collections; negative number = error).
- CRUD: `POST` bare / `GET` / `PUT ?mkey=` / `DELETE ?mkey=`; child tables
  `/api/<parent>_child_<table>?pkey=<parent>&mkey=<row>`. Paths are the CLI
  tree flattened with underscores (`load_balance_pool`).
- Status endpoint is `/api/platform/version` (there is no
  `/api/system/status`). No REST transport exists for config-restore or
  firmware — those remain SSH/manual by design.
- Cert upload: multipart to `/api/upload/certificate_local` with **file
  parts** `cert`/`key` (`type=CertKey`); the text mode fails.

`client_for(appliance)` dispatches by `appliance.kind` — use it instead of
importing a concrete client in views.

## 7. Service layer map

Grouped tour of `app/services/` (~80 modules). The NAF block each group
belongs to is given in brackets ([naf-alignment.md](naf-alignment.md) §4 is
the full naming table):

- **Device I/O & cache** [NAF: Collector for the reads, Observability for
  the cache]: `device_sync`, `deep_capture`, `analysis_deep`,
  `read_layer`, `device_store`, `rediscovery`, `inventory_metrics`,
  `device_context`, `hardware`, `ha`, `cluster`.
- **Policy & objects** [NAF: Executor for the writes; `baselines` and
  `templates` are Intent]: `policy_ops` (clone/migrate/enable/disable +
  preflight), `policy_form`, `policy_graph`, `policy_links`, `objform` (the
  form engine), `fortiweb_field_schema` (create-field seeds), `clone`,
  `clone_rules` (admin dummy-IP policy), `capacity`, `naming`, `baselines`,
  `templates`, `bulk` (background fleet applies), `line_profiles`
  (`line_plan` — the one author of "what does this line get"),
  `spo_wizard` (plan-first policy build: refuse up front, apply, then
  compensate only what the run recorded doing).
- **WAF:** `waf_specs` (catalog registration), `signature_catalog`,
  `wpp_exceptions` (rules 1–4 enforcement), `exception_inject`,
  `exception_detect`, `regex_lab`, `section_taxonomy`, `wp_menu`.
- **Certificates:** `cert_manager` (scan/issue/lifecycle/dispatch-by-kind),
  `cert_adc`, `cert_ssh`, `cert_probe`.
- **Ops & automation** [NAF: Orchestrator]: `jobs` (framework), `deep_jobs`, `scheduled_actions`
  (catalog + executor), `scheduler` (pure next-run math), `change_requests`,
  `backup` (REST + SSH fallback vault), `logcollect`, `inspector`,
  `flash_report`, `release_notes`, `git_service`, `system backup` (via
  views/system_backup).
- **Platform** [NAF: Presentation for access and notifications]: `product_scope`, `access`/`auth_store`/`directory_auth`
  (RBAC + LDAP/RADIUS), `audit`, `notifications`, `email_service`,
  `encryption`, `lock_service`, `db_reports`/`report_builder`,
  `dbintrospect`, `dns_tool`, `dns_providers/` (the N-backend IPAM/DDI
  registry; `resolver` is the SOLE AUTHOR of "which backend answers
  this" — most specific scope wins, and an exact tie is refused rather
  than broken by row order), `fleet_objects`, `datasheets`,
  `bug_reports`.
- **FortiADC:** `adc_menu`, `adc_objform`, `adc_ops` (presets, discovery
  plan, VS inspector, health battery) — ADC-specific logic lives *only*
  here, enforced by the separation test.
- **Developer tools:** `lua_studio`, `py_console`, `plugin_sandbox`,
  `*_examples` (gated developer consoles with sandboxing).

## 8. Security engineering

- **AuthN:** local accounts (scrypt), optional TOTP 2FA, LDAP/RADIUS
  directory auth. Per-account lockout (10 fails → 15 min). Login rate-limit
  5/min/IP. Session cookies are Secure; the app is intended to live behind a
  TLS edge.
- **AuthZ:** role → permission gates (`config_write`, `user_manage`,
  `registry_edit`, `backup`, …) checked in views; Settings and Database are
  admin-only; API tokens are owner-capped (a token can never out-privilege
  its owner, and dies with them).
- **CSP (locked down):** `script-src-elem 'self' 'nonce-…'` (no
  unsafe-inline), **`script-src-attr 'none'`** (zero inline handlers —
  everything is `addEventListener` in nonced blocks), nonced style elements;
  only `style-src-attr` remains permissive. Turbo Drive requires re-stamping
  the live nonce onto body `<style>`/`<script>` before render
  (`turbo-boot.js`) — see §13.
- **CSRF:** Flask-WTF everywhere; the global fetch wrapper injects
  `X-CSRFToken` on same-origin fetches.
- **Secrets at rest:** appliance passwords Fernet-encrypted
  (`FERNET_KEY`); API tokens stored hashed, shown once; masked columns in
  the DB introspection tools; CA/ACME EAB secrets encrypted in settings.
- **Write safety:** dry-run default on every device write; snapshot + audit
  + change history on apply; command templates for external CAs are
  shlex-parsed *before* token substitution (no argv injection); SSH layer
  exposes read-only presets and validates `show`/`get`/`diagnose` scopes;
  destructive automation (firmware flash) requires an approved Change
  Request window; proxy API routes enforce appliance-kind guards.
- **Rate limiting:** Redis-backed Flask-Limiter; `TRUSTED_PROXIES` respected
  for client IPs.
- **Hardened unit:** non-root user, `ProtectSystem=strict`, `PrivateTmp`,
  `NoNewPrivileges`; container-level nftables restrict :8000 to the edge.

## 9. Frontend architecture

- **No SPA framework.** Server-rendered Jinja + **Hotwire Turbo Drive** for
  snappy navigation, vanilla JS modules under `app/static/js/`.
- **CSP-safe patterns:** all behavior binds via `addEventListener` inside
  nonced `<script>` blocks or external files; dynamic fragments re-stamp the
  document's live nonce; JSON islands
  (`<script type="application/json">`) pass data to JS.
- **`asset()`** helper cache-busts static files by mtime — JS/CSS changes
  need no service restart.
- **Reusable widgets:** the jobs dock (`jobs.js`, reconnects to any active
  job across navigation and auto-refreshes target pages on completion), the
  slide-over object-editor panels (`objedit_drawer.js`, stackable, promote
  create→edit, write back to the opening dropdown), the fleet map renderer
  (`fleet_map.js`, pure SVG), the ER diagram (`er_diagram.js`), the report
  builder wizard (`report_builder.js`).
- **Per-tab ADOM:** `sessionStorage.fmAdom` + `X-ADOM` header stamping in
  `turbo-boot.js` / the global fetch wrapper (§3).

- **Tables fit their box** (`main.js`, "Tables fit their container"; CSS
  `.fw-fit-*` in `fortiweb.css`): one opt-out pass over every visible
  `<table>` in `#fw-main` at ≥ 769 px — wrap text, clip pathological values
  (one token > 40 chars or > 300 chars) to 320 px with `title`, hide
  low-priority columns from the right behind a *Show all* toggle, and finally
  break long words. New tables need nothing; to steer it, mark headers:
  `th[data-priority="1..5"]` (1 = hidden last, 5 = first, unmarked = 3),
  `th[data-keep]` (never hidden; the checkbox, first identifying column,
  Status and `.actions-col` are kept anyway), `[data-fit="off"]` on the table
  or an ancestor to opt out. Cells are hidden with a class, never removed, so
  `td[i]` indexing keeps working. Row actions: at most 2–3 visible buttons in
  `.fw-row-actions`, the rest in a `.dropdown.fw-row-more` with
  `data-bs-popper-config='{"strategy":"fixed"}'` so the menu escapes the
  table's scroll box.

### 9.1 Third-party browser assets (vendored, never a CDN)

The console **never loads a script, stylesheet or font from another origin**.
SATOM installs into isolated management networks, and an offline install must
render exactly like an online one. A CDN reference there shows no error
message: every reload waits for the request to time out (10–20 s per F5) and
the page comes back without icons. 2.4.1 shipped in that state, with Bootstrap
Icons loading from `cdn.jsdelivr.net`.

Every third-party file is served from `app/static/vendor/` and ships inside
every package (offline bundles, the Docker image, the source tree). The list,
with the upstream link each file was taken from:

| Asset | Version | License | Upstream | Taken from | Local path |
|---|---|---|---|---|---|
| Bootstrap | 5.3.3 | MIT | https://getbootstrap.com/ | https://registry.npmjs.org/bootstrap/-/bootstrap-5.3.3.tgz | `vendor/bootstrap/` |
| Bootstrap Icons | 1.11.3 | MIT | https://icons.getbootstrap.com/ | https://registry.npmjs.org/bootstrap-icons/-/bootstrap-icons-1.11.3.tgz | `vendor/bootstrap-icons/` (CSS + `fonts/` + `LICENSE`) |
| Chart.js | 4.4.4 | MIT | https://www.chartjs.org/ | https://cdn.jsdelivr.net/npm/chart.js@4.4.4/dist/chart.umd.min.js | `vendor/chart/` |
| Toast UI Editor | 3.2.2 | MIT (bundles ProseMirror, MIT; DOMPurify, Apache-2.0/MPL-2.0) | https://ui.toast.com/tui-editor | https://uicdn.toast.com/editor/3.2.2/toastui-editor-all.min.js (the npm UMD needs ProseMirror as separate globals); CSS and `i18n/` from https://registry.npmjs.org/@toast-ui/editor/-/editor-3.2.2.tgz | `vendor/toastui-editor/` (Wiki editor only) |
| rrweb | 2.3.1 | MIT | https://www.rrweb.io/ | https://registry.npmjs.org/rrweb/-/rrweb-2.3.1.tgz (`dist/rrweb.umd.min.cjs` saved as `.js` so it is served as JavaScript, content byte-identical; `dist/style.min.css`) | `vendor/rrweb/` (Session analysis only: loaded while a user is recorded, and on the replay view) |
| Inter | 4.1 | SIL OFL 1.1 | https://rsms.me/inter/ | https://github.com/rsms/inter/releases/download/v4.1/Inter-4.1.zip (no published digest: cross-checked byte-identical to `inter-ui` 4.1.1 on npm, integrity verified) | `vendor/inter/` (variable roman + italic + `LICENSE.txt`; `@font-face` in `css/fortiweb.css`) |

`app/static/vendor/MANIFEST.json` is the authoritative record: version,
license, source URL and the SHA-256 of every file. Each file was checked
byte-identical to its source when it was vendored.

**Adding or upgrading an asset:**

1. Download it from the package registry and check the package against its
   published integrity (`npm view <pkg>@<ver> dist.integrity` against
   `openssl dgst -sha512 -binary <tgz> | base64`).
2. Copy the files you need into `app/static/vendor/<asset>/`, keeping the
   relative layout the stylesheet expects (Bootstrap Icons' CSS reaches its
   fonts by `url("fonts/...")`).
3. Add the entry and its `sha256sum` values to `MANIFEST.json`, a row to the
   table above, and the credit to `NOTICE`.
4. Reference it with `url_for('static', filename='vendor/...')`. Never add an
   origin to the CSP in `app/factory/security.py`: it names none for scripts, styles
   or fonts, so a CDN reference is blocked even if one gets through.

`tests/test_offline_assets.py` enforces all of this. It checks the shape of
the reference, not a list of names: any template, first-party stylesheet or
script that loads from another origin fails, as does a CSP that allows one, a
vendored file missing from the manifest or with a different hash, a vendored
stylesheet pointing at a file that does not ship, and an asset absent from
this table or from `NOTICE` (safeguards §199).

## 10. Testing

- **Run:** never on a node — not on the primary, the standby or any
  production install. Tests run on the separate **satom-audit** service:
  `satom-audit-run tests/test_x.py` from your session (uncommitted work travels
  as a patch over the HEAD of `main`, `--patch` / `--patch-from-host`). About
  24,000 tests across 855 files; no device, network, or display needed —
  clients are duck-typed fakes. Details: the internal testing guide (`docs/testing-guide.md`).
- **Coverage style:** service-level unit tests + Flask test-client
  integration tests (blueprints, permissions, CSRF exemptions in TESTING
  mode) + anti-drift guards (registry backing, product separation, typed
  projection schema, section catalogs, template locks).
- **In-process smoke pattern:** `create_app()` + test client with
  `session['product']` and `_user_id` set (product gate redirects otherwise).

### Scope a run to the zone you changed

The full suite runs **nightly** on satom-audit against the HEAD of `main`, and
on demand only when someone explicitly asks for it — it is not the reflex
after every edit, and a release does not run it unless it is started with
`with_suite`. Select the files by name and send those to the audit runner:

```bash
ls tests/ | grep -iE '<modules you touched>'
satom-audit-run tests/test_a.py tests/test_b.py
```

That is seconds to a couple of minutes. What the nightly run catches and a
targeted one does not is **cross-breakage between concurrent authors**; treat
a red nightly as a thing to fix on top, not as a reason to widen the default.

### Mutation is what replaces the breadth you skipped

**A guard that does not bite is decoration, not verification.** For every new
guard: undo the fix — or break the invariant — that it claims to protect,
re-run *that* guard, confirm it fails, restore the tree. A guard that survives
its own mutation gets rewritten or deleted.

- **Judge by the exit code, and only `rc == 1` is a test failure** (`rc == 4`
  is a usage error, `rc == 5` collected nothing). The final pytest summary
  line does not always reach the log buffer under `pct exec`/CI or with `-q`,
  so a harness that greps the output for `failed` reports **false survivors** —
  it has happened twice here, once because the grep was case-sensitive and
  pytest prints `FAILED`. Count tests with `--collect-only -q`.
- **Assert on code with its comments stripped.** A guard that forbids a
  substring will happily match the comment *explaining the guard*, and pass
  against a tree that has the defect. Bound the window by the next function,
  not by a character count.
- **Never two pytest processes on one checkout.** They contend, and editing
  the tree under a running suite invalidates both results. Kill by PID
  (`pgrep -af 'venv/bin/python -m py[t]est'`) — never `pkill -f pytest`, which
  matches the shell that launched it and kills your own session. Clear
  `__pycache__` before relaunching.
- **Local pitfalls:** stale root-owned `/tmp/pytest-of-root` dirs break runs
  executed as the service user (one more reason pytest no longer runs on a
  node); smoke tests
  through HTTP must use the HTTPS edge URL (Secure cookies) and carry the
  CSRF token from a rendered page's `meta[name=csrf-token]`.

### What a run on the standby does and does not prove

`conftest.py` builds a **SQLite database in a tmpdir**. It never touches the
node's PostgreSQL, its read-only replica role, its metrics store or its standby
wiring — so the suite executed there is the same code, on the same Python,
against the same fakes as on the primary. **It measures the disk, not the
deployment.**

That matters because the two nodes need not have the same storage. Measured
with 300 × 4 KiB `fdatasync`:

| node | per fsync | 300 fsyncs |
|---|---|---|
| primary, SSD-backed | 0.7 ms | 0.21 s |
| standby, spinning disk | 54 ms | 16.4 s |

77×, which turned a 45-minute suite into roughly **29 hours** with the process
parked in `D` state on `jbd2_log_wait_commit` instead of computing anything.
That measurement is one reason the suite no longer runs on any node: run it on
satom-audit instead.

**The standby's own gate is different, and it is fast:** it converged to the
primary's HEAD, the unit starts, `/healthz` answers `200` on the app port *and*
through the TLS edge, and `systemctl list-units --failed` is empty. That
exercises precisely what only the standby can fail at — the update path, the
migrations against its own database, the packaging — none of which the suite
would have covered anyway.

## 11. Background jobs framework

`services/jobs.py` — file-backed jobs (`data/jobs/*.json`), multi-worker
safe:

- `create_job(type, meta)` → id (timestamp + uuid suffix); workers run in
  threads via `run_async`; `update_job` for flat fields, **`mutate_job`** for
  atomic read-modify-write of nested meta.
- **Cooperative control:** `checkpoint()` in worker loops honors stop
  (raises) and pause (parks in place); jobs marked `cancelable=False`
  (firmware flash) refuse both. States: pending / running / pausing / paused
  / cancelling / success / error.
- **Orphan sweep at boot:** any non-terminal job whose recorded PID no longer
  exists is marked error ("the service restarted").
- Jobs carry `by` (owner), `host`/`pid`, product stamp, and an optional
  `result.reload_path` that tells the jobs dock which page to auto-refresh.
- **Rule: never call `url_for` inside a worker** — resolve URLs in the
  request handler and pass strings in (workers have no request context).
- The generic error handler must not overwrite a worker-recorded error
  (guarded via the active-jobs set).

### 11.1 Device actions run as jobs (`services/device_jobs.py`)

Every POST of a blueprint in `DEVICE_BLUEPRINTS` is wrapped at the end of
`create_app` (`device_jobs.install`), except the endpoints in `EXCLUDED`
(each with its reason). `tests/test_device_jobs.py` fails on a POST of those
blueprints that is in neither list, and on a wrapped view that starts its own
job.

- **Replay, not rewrite.** A first `before_request` buffers the raw body of
  wrapped POSTs before anything parses it. The wrapper creates a
  `device_action` job and the job thread pushes a fresh request context built
  from a copy of the environ with that body, then runs `preprocess_request`
  and the original view. Errors go through `handle_user_exception`, as
  inline.
- **Inline window.** The request waits `INLINE_S` (2 s,
  `SATOM_JOB_INLINE_S`). If the job finished, its response is returned and its
  session changes (flashes) are applied. If not: `202` +
  `X-SATOM-Job` for fetch callers (`Sec-Fetch-Mode` other than `navigate`),
  `303 /jobs/<id>/wait` for navigations and Turbo forms.
- **Stored response.** `data/jobs/responses/<id>.resp` (status, headers
  without cookies/CSP, base64 body up to 50 MB, session diff). Replayed by
  `GET /jobs/<id>/response`, owner only. Pruned with the job files.
- **Progress + queue** (`services/job_progress.py`). The job thread binds a
  `JobSink`. `BaseClient._request` and the read-only SSH console call
  `before_call` / `after_call` on it: every call is a step, and the first
  call of an exclusive (write) job takes an `flock` on
  `data/jobs/locks/<host>.lock`. A job holds at most one lock and only waits
  while it holds none, so there is no deadlock; the kernel releases the lock if
  the worker dies. Holding the lock sets `cancelable=False`. Read/write is
  decided by the endpoint's words (`is_read`): any write word wins.
  `job_progress.step(label, percent)` adds a named phase.
- **Ledger hygiene.** A job that finished inline without a single device call
  is deleted.
- **Pass-through:** non-POST, `Authorization: Bearer`, a standby node, the test
  suite unless `DEVICE_JOBS_ENABLED`, `SATOM_DEVICE_JOBS=0`.
- **Frontend.** `jobs.js` wraps `window.fetch`: a `202` with `X-SATOM-Job` is
  tracked in the dock and the caller's promise resolves with
  `/jobs/<id>/response`. Turbo keeps its own fetch (captured before), which
  is why Turbo form posts get the redirect instead. The dock fires
  `satom:job` events (`start` / `end`).
- Sub-threads that a view starts itself (thread pools) have no sink: their
  calls are neither logged nor queued.

## 12. Extending the app

- **New REST endpoint:** add a row from the product's API console (or the
  YAML seed for new installs). Code resolves it by logical name — no path constants.
- **New blueprint:** create `app/views/x.py`, register it in
  `app/__init__.py` (global or `/web`-scoped) and choose its gate set
  (`adc_bps`…) in `app/factory/gates.py`,
  add the nav entry in `templates/base.html`, gate with a permission
  decorator.
- **New scheduled action:** add an `ActionSpec` to
  `services/scheduled_actions.py` wrapping an existing service function;
  it appears in the admin catalog automatically.
- **New WAF object kind:** regenerate `waf_specs.json` in the desktop
  project and sync it — do not hand-edit (a `.gitignore` gotcha once
  silently dropped `app/registry/data/`; it is anchored to `/data/` now).
- **New typed projection:** add the spec + a `CREATE TABLE` migration
  (append-only); a schema-parity test guards spec↔table drift.
- **New report:** prefer a built-in seeded in `services/report_builder.py`
  (auto-validated at boot) or let users build one with the wizard.
- **Versioning:** repo-root `VERSION` + tags; keep additive DB changes in
  `_ensure_columns()` *and* a real Alembic migration for fresh installs.

## 13. Conventions & hard-won gotchas

The internal project knowledge base carries the full, dated history. The ones you will hit first:

1. **License-locked devices 423 the whole REST API** (`-20010`) with no
   `results` key — always read through `list_with_error`, never assume
   empty-list means empty.
2. **By-parent sub-tables leak the parent collection** on path-style reads —
   use `?mkey=` scoped reads.
3. **Strip auto-assigned ids before re-POSTing** a GET payload (all
   hyphenated `*-id` + `index`) or the CMDB rejects with errcode 10.
4. **FortiWeb silently ignores inline sub-object arrays** on parent POSTs —
   split them into by-parent row creates.
5. **NTP servers:** add = path-style POST (no `?mkey=`); there is no per-row
   delete — removal is a replace-set. Modeled in `objedit` as a singleton
   sub-table.
6. **Turbo + CSP:** any dynamically (re)inserted `<script>`/`<style>` must
   carry the *document's* live nonce — Turbo copies the fetched response's
   nonce otherwise and the browser silently drops the element.
7. **`_adom` form scoping** is read for urlencoded POSTs only — parsing
   multipart in `before_request` would consume upload streams.
8. **Two files share the basename `cert_manager.py`** (service and view) —
   when staging copies over SSH/`pct push`, use unique staging names or they
   overwrite each other. Same for any multi-source `scp` (two sources into
   one target path create a directory).
9. **`python3` everywhere** (no `python` binary on the hosts); use the venv
   interpreter for anything importing the app, with `.env` loaded.
10. **Restart discipline:** Python/template changes need a service restart;
    static JS/CSS do not (`asset()` mtime busting).
11. **Backups on unlicensed boxes:** device-side REST backup returns
    `-20010`/`-901`; the SSH `show full-configuration` fallback is the
    reliable path (and the vault note records why).
12. **The registry is a cross-firmware superset:** an endpoint absent on a
    given firmware answers `-20001` and must degrade to "empty", not error.
    Where a box is known, resolve per build (`loader.resolve_for`) instead
    of calling a name its firmware was measured not to serve.
