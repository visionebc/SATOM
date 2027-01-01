# SATOM architecture

SATOM is a multi-user Flask application that manages Fortinet appliances (FortiWeb, FortiGate, FortiADC, FortiAuthenticator, FortiAnalyzer) and Linux servers from one web UI and one versioned REST API. A browser or an API client reaches nginx on the node, which proxies to gunicorn on loopback; `create_app()` builds the Flask app and its 13 global before-request gates decide login, ADOM scope, IP allow-list, CSRF and rate limits before any blueprint runs.

Views and API handlers are thin: they call services in `app/services`, which talk to appliances through the httpx clients in `app/clients` and keep their state in PostgreSQL through the SQLAlchemy models. Device POSTs are replayed in job threads so a slow appliance never holds a request open.

Work that is not a request runs elsewhere: `satom-scheduler` (primary only) executes scheduled actions, device sync and metrics scrapes; `satom-reconciler` keeps the HA standby on the pushed code; `satom-updater` (root) applies update packages queued by the web worker. Plugin Studio apps and signed code plugins extend the product, and untrusted scripts run inside a bubblewrap sandbox.

Configuration history goes to a content-addressed source-of-truth store, time series to a local VictoriaMetrics, and every administrative action to the audit log.

## Diagram

```mermaid
flowchart LR
  operator(("Operator / API client"))
  appliances["Fortinet appliances and servers"]
  postgres[("PostgreSQL")]
  vmetrics[("VictoriaMetrics")]
  subgraph G_access["Entry and access"]
    direction TB
    factory["App factory and gates"]
    auth["Authentication and 2FA"]
    rbac["Permissions"]
    scope["Product (ADOM) scope"]
    api["Versioned REST API"]
  end
  subgraph G_manage["Appliance management"]
    direction TB
    views["Web UI blueprints"]
    waf["Policy and WAF"]
    objform["Object editor"]
    registry[("Endpoint registry")]
    devjobs["Device jobs"]
    clients["Appliance clients"]
  end
  subgraph G_ops["Operations and automation"]
    direction TB
    devops["Device operations"]
    certs["Certificate lifecycle"]
    cr["Change requests"]
    sync["Device sync"]
    sot[("Config source of truth")]
    sched["Scheduler and scheduled actions"]
    triggers["Event triggers"]
  end
  subgraph G_observe["Observability"]
    direction TB
    metrics["Metrics collection"]
    sentinel["Sentinel threat pipeline"]
    reports["Reports"]
  end
  subgraph G_extend["Extensions"]
    direction TB
    studio["Plugin Studio apps"]
    codeplugins["Signed code plugins"]
    scripts["Script library and runners"]
    sandbox["Sandbox (bubblewrap)"]
  end
  subgraph G_platform["Data and platform"]
    direction TB
    models[("Application data (models)")]
    settings[("Shared settings")]
    audit[("Audit log")]
    reconciler["HA reconciler"]
    updater["Update runner (root)"]
  end
  operator -.->|"HTTPS via nginx + gunicorn"| factory
  factory -->|"registers"| auth
  factory -->|"resolves ADOM"| scope
  factory -->|"mounts blueprints"| views
  factory -.->|"mounts /api/v1 (blueprint list)"| api
  factory -->|"mounts /x/slug"| codeplugins
  views -->|"require_permission"| rbac
  views -->|"includes"| waf
  waf -->|"reads synced config"| sot
  views -->|"edits objects"| objform
  objform -->|"endpoint schema"| registry
  views -->|"backup / restore / firmware"| devops
  devops -->|"device calls"| clients
  views -->|"manages certificates"| certs
  views -->|"gates risky actions"| cr
  sched -->|"device_sync action"| sync
  sync -->|"stores snapshots"| sot
  sync -->|"reads config"| clients
  sched -->|"metrics_scrape"| metrics
  metrics -.->|"import/prometheus"| vmetrics
  triggers -->|"fires actions"| sched
  views -->|"Sentinel pages"| sentinel
  views -->|"report builder"| reports
  views -->|"Plugin Studio"| studio
  clients -.->|"REST over TLS (httpx)"| appliances
  views -->|"log_action"| audit
  views -->|"reads settings"| settings
  models -.->|"SQLAlchemy"| postgres
  views -->|"ORM"| models
  views -->|"queues updates"| updater
  reconciler -->|"node state"| models
  api -->|"tokens, ORM"| models
  factory -->|"replays device POSTs"| devjobs
  certs -->|"pushes certificates"| devops
  studio -->|"app scripts"| scripts
  scripts -->|"runs in jail"| sandbox
  classDef c_access fill:#dbeafe,stroke:#3b82f6,stroke-width:1.5px,color:#0f172a
  class factory,auth,rbac,scope,api c_access
  style G_access fill:#ffffff,stroke:#3b82f6,stroke-dasharray:4 3
  classDef c_manage fill:#fef3c7,stroke:#d97706,stroke-width:1.5px,color:#0f172a
  class views,waf,objform,registry,devjobs,clients c_manage
  style G_manage fill:#ffffff,stroke:#d97706,stroke-dasharray:4 3
  classDef c_ops fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px,color:#0f172a
  class devops,certs,cr,sync,sot,sched,triggers c_ops
  style G_ops fill:#ffffff,stroke:#16a34a,stroke-dasharray:4 3
  classDef c_observe fill:#ffe4e6,stroke:#e11d48,stroke-width:1.5px,color:#0f172a
  class metrics,sentinel,reports c_observe
  style G_observe fill:#ffffff,stroke:#e11d48,stroke-dasharray:4 3
  classDef c_extend fill:#e0e7ff,stroke:#4f46e5,stroke-width:1.5px,color:#0f172a
  class studio,codeplugins,scripts,sandbox c_extend
  style G_extend fill:#ffffff,stroke:#4f46e5,stroke-dasharray:4 3
  classDef c_platform fill:#f1f5f9,stroke:#475569,stroke-width:1.5px,color:#0f172a
  class models,settings,audit,reconciler,updater c_platform
  style G_platform fill:#ffffff,stroke:#475569,stroke-dasharray:4 3
  classDef c_ext fill:#e2e8f0,stroke:#334155,stroke-width:1.5px,color:#0f172a
  class operator,appliances,postgres,vmetrics c_ext
  click factory "dev-f-wsgi-py.html"
  click auth "dev-f-app-auth-routes-py.html"
  click rbac "dev-f-app-auth-decorators-py.html"
  click scope "dev-f-app-services-product-scope-py.html"
  click api "dev-p-app-api-v1.html"
  click views "dev-p-app-views.html"
  click waf "dev-f-app-views-waf-py.html"
  click objform "dev-f-app-services-objform-py.html"
  click registry "dev-p-app-registry.html"
  click devjobs "dev-f-app-services-device-jobs-py.html"
  click clients "dev-p-app-clients.html"
  click devops "dev-f-app-services-fortiweb-ops-py.html"
  click certs "dev-f-app-services-cert-manager-py.html"
  click cr "dev-f-app-services-change-requests-py.html"
  click sync "dev-f-app-services-device-sync-py.html"
  click sot "dev-f-app-services-sot-store-py.html"
  click sched "dev-f-app-scheduler-runtime-py.html"
  click triggers "dev-f-app-services-trigger-engine-py.html"
  click metrics "dev-f-app-services-metrics-collect-py.html"
  click sentinel "dev-p-app-services-sentinel.html"
  click reports "dev-f-app-services-report-builder-py.html"
  click studio "dev-f-app-services-studio-apps-py.html"
  click codeplugins "dev-f-app-services-plugin-code-py.html"
  click scripts "dev-f-app-services-script-library-py.html"
  click sandbox "dev-f-app-services-sandbox-py.html"
  click models "dev-f-app-models-py.html"
  click settings "dev-f-app-services-settings-store-py.html"
  click audit "dev-f-app-services-audit-py.html"
  click reconciler "dev-f-app-reconciler-runtime-py.html"
  click updater "dev-f-deploy-self-update-runner-py.html"
```

## Components

### Entry and access

Every request enters through the WSGI app built by create_app(). Login, 2FA and idle-session locking live in app/auth; permission decorators and the access gates decide what each user may reach; the ADOM (product) scope is resolved per request; API clients authenticate with bearer tokens on /api/v1.

- **App factory and gates** — [`wsgi.py`](dev-f-wsgi-py.html), [`app/__init__.py`](dev-f-app-init-py.html), [`app/factory/gates.py`](dev-f-app-factory-gates-py.html), [`app/factory/template_env.py`](dev-f-app-factory-template-env-py.html), [`app/factory/security.py`](dev-f-app-factory-security-py.html), [`app/factory/health.py`](dev-f-app-factory-health-py.html), [`app/factory/cli.py`](dev-f-app-factory-cli-py.html), [`app/factory/database.py`](dev-f-app-factory-database-py.html)
- **Authentication and 2FA** — [`app/auth/routes.py`](dev-f-app-auth-routes-py.html), [`app/auth/session_lock.py`](dev-f-app-auth-session-lock-py.html), [`app/services/twofa.py`](dev-f-app-services-twofa-py.html)
- **Permissions** — [`app/auth/decorators.py`](dev-f-app-auth-decorators-py.html), [`app/permissions.py`](dev-f-app-permissions-py.html), [`app/services/access.py`](dev-f-app-services-access-py.html)
- **Product (ADOM) scope** — [`app/services/product_scope.py`](dev-f-app-services-product-scope-py.html)
- **Versioned REST API** — [`app/api_v1/`](dev-p-app-api-v1.html)

### Appliance management

The web UI is ~125 blueprints. Policy and WAF pages, the generic object editor and the endpoint registry describe what can be read or written on each appliance; device POSTs are replayed in job threads; the httpx clients do the actual REST calls.

- **Web UI blueprints** — [`app/views/`](dev-p-app-views.html)
- **Policy and WAF** — [`app/views/waf.py`](dev-f-app-views-waf-py.html), [`app/services/waf_fleet.py`](dev-f-app-services-waf-fleet-py.html), [`app/services/wpp_exceptions.py`](dev-f-app-services-wpp-exceptions-py.html)
- **Object editor** — [`app/services/objform.py`](dev-f-app-services-objform-py.html)
- **Endpoint registry** — [`app/registry/`](dev-p-app-registry.html)
- **Device jobs** — [`app/services/device_jobs.py`](dev-f-app-services-device-jobs-py.html), [`app/services/jobs.py`](dev-f-app-services-jobs-py.html)
- **Appliance clients** — [`app/clients/`](dev-p-app-clients.html)

### Operations and automation

Device operations (backup, restore, firmware), certificate lifecycle, change requests, device sync into the source-of-truth store, scheduled actions and event triggers: the automation that runs on top of the appliance clients.

- **Device operations** — [`app/services/fortiweb_ops.py`](dev-f-app-services-fortiweb-ops-py.html), [`app/services/policy_ops.py`](dev-f-app-services-policy-ops-py.html), [`app/services/adc_ops.py`](dev-f-app-services-adc-ops-py.html)
- **Certificate lifecycle** — [`app/services/cert_manager.py`](dev-f-app-services-cert-manager-py.html), [`app/services/cert_service.py`](dev-f-app-services-cert-service-py.html)
- **Change requests** — [`app/services/change_requests.py`](dev-f-app-services-change-requests-py.html)
- **Device sync** — [`app/services/device_sync.py`](dev-f-app-services-device-sync-py.html)
- **Config source of truth** — [`app/services/sot_store.py`](dev-f-app-services-sot-store-py.html)
- **Scheduler and scheduled actions** — [`app/scheduler_runtime.py`](dev-f-app-scheduler-runtime-py.html), [`app/services/scheduled_actions.py`](dev-f-app-services-scheduled-actions-py.html)
- **Event triggers** — [`app/services/trigger_engine.py`](dev-f-app-services-trigger-engine-py.html)

### Observability

Metrics are scraped per device and collector and written to VictoriaMetrics; the Sentinel pipeline turns events into detections; reports are built from the stored data.

- **Metrics collection** — [`app/services/metrics_collect.py`](dev-f-app-services-metrics-collect-py.html), [`app/services/vm_store.py`](dev-f-app-services-vm-store-py.html)
- **Sentinel threat pipeline** — [`app/services/sentinel/`](dev-p-app-services-sentinel.html)
- **Reports** — [`app/services/report_builder.py`](dev-f-app-services-report-builder-py.html)

### Extensions

Plugin Studio apps, signed code plugins mounted at /x/<slug>/, and the bubblewrap sandbox that runs scripts, hooks and diagram jobs outside the web process.

- **Plugin Studio apps** — [`app/services/studio_apps.py`](dev-f-app-services-studio-apps-py.html)
- **Signed code plugins** — [`app/services/plugin_code.py`](dev-f-app-services-plugin-code-py.html)
- **Script library and runners** — [`app/services/script_library.py`](dev-f-app-services-script-library-py.html), [`app/services/script_runner.py`](dev-f-app-services-script-runner-py.html), [`app/services/hook_runner.py`](dev-f-app-services-hook-runner-py.html), [`app/services/diagram_runner.py`](dev-f-app-services-diagram-runner-py.html)
- **Sandbox (bubblewrap)** — [`app/services/sandbox.py`](dev-f-app-services-sandbox-py.html)

### Data and platform

The SQLAlchemy models over PostgreSQL, the shared settings store, the audit log, the HA reconciler and the root update runner that applies signed update packages.

- **Application data (models)** — [`app/models.py`](dev-f-app-models-py.html)
- **Shared settings** — [`app/services/settings_store.py`](dev-f-app-services-settings-store-py.html)
- **Audit log** — [`app/services/audit.py`](dev-f-app-services-audit-py.html)
- **HA reconciler** — [`app/reconciler_runtime.py`](dev-f-app-reconciler-runtime-py.html), [`app/services/reconciler.py`](dev-f-app-services-reconciler-py.html)
- **Update runner (root)** — [`deploy/self_update_runner.py`](dev-f-deploy-self-update-runner-py.html), [`app/services/self_update.py`](dev-f-app-services-self-update-py.html)

## Relationships

- Operator / API client → App factory and gates: HTTPS via nginx + gunicorn (runtime, `deploy/satom.service:15`)
- App factory and gates → Authentication and 2FA: registers
- App factory and gates → Product (ADOM) scope: resolves ADOM
- App factory and gates → Web UI blueprints: mounts blueprints
- App factory and gates → Versioned REST API: mounts /api/v1 (blueprint list) (runtime, `app/__init__.py:436`)
- App factory and gates → Signed code plugins: mounts /x/slug
- Web UI blueprints → Permissions: require_permission
- Web UI blueprints → Policy and WAF: includes
- Policy and WAF → Config source of truth: reads synced config
- Web UI blueprints → Object editor: edits objects
- Object editor → Endpoint registry: endpoint schema
- Web UI blueprints → Device operations: backup / restore / firmware
- Device operations → Appliance clients: device calls
- Web UI blueprints → Certificate lifecycle: manages certificates
- Web UI blueprints → Change requests: gates risky actions
- Scheduler and scheduled actions → Device sync: device_sync action
- Device sync → Config source of truth: stores snapshots
- Device sync → Appliance clients: reads config
- Scheduler and scheduled actions → Metrics collection: metrics_scrape
- Metrics collection → VictoriaMetrics: import/prometheus (runtime, `app/services/vm_store.py:177`)
- Event triggers → Scheduler and scheduled actions: fires actions
- Web UI blueprints → Sentinel threat pipeline: Sentinel pages
- Web UI blueprints → Reports: report builder
- Web UI blueprints → Plugin Studio apps: Plugin Studio
- Appliance clients → Fortinet appliances and servers: REST over TLS (httpx) (runtime, `app/clients/base.py:134`)
- Web UI blueprints → Audit log: log_action
- Web UI blueprints → Shared settings: reads settings
- Application data (models) → PostgreSQL: SQLAlchemy (runtime, `app/config.py:231`)
- Web UI blueprints → Application data (models): ORM
- Web UI blueprints → Update runner (root): queues updates
- HA reconciler → Application data (models): node state
- Versioned REST API → Application data (models): tokens, ORM
- App factory and gates → Device jobs: replays device POSTs
- Certificate lifecycle → Device operations: pushes certificates
- Plugin Studio apps → Script library and runners: app scripts
- Script library and runners → Sandbox (bubblewrap): runs in jail
