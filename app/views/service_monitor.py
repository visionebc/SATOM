"""Service Monitor — runtime telemetry read over the appliance's monitor API.

Split out of Deep monitors on 2026-07-28 at the operator's request. The four
kinds here answer *how much is this service actually carrying right now*:
concurrent sessions box-wide, sessions + latency + backend health per server
policy, HTTP throughput, and HTTP transaction volume.

Why they earn their own page rather than five more rows under Deep monitors:

* **Different acquisition.** Every kind here is a REST call to the appliance's
  monitor API. None opens an SSH session. VERIFIED on fw7 (2026-07-28): the
  cmdb is licence-locked — every config read returns HTTP 423 ``-20010`` — and
  ``status.systemresource``, ``policystatus`` and ``policytraffic`` still answer
  200. These probes cover exactly the devices whose hourly ``device_sync`` has
  been failing for days.
* **Different question.** Deep monitors ask *is it up*. These ask *how much*.
  A page that mixes a binary health check with a traffic gauge makes the reader
  do the sorting.
* **Different product surface, per KIND.** Sessions and throughput exist for
  FortiWeb server policies and FortiADC virtual servers, transactions only for
  FortiWeb; the licence and FortiToken kinds are FortiAuthenticator-only. ``deep_monitor.KIND_PRODUCTS`` is the single map the runner,
  discovery and the form all consult, so an unsupported combination is refused
  at creation rather than reported as silent zeroes.

An identity appliance has no throughput to measure. What bounds a
FortiAuthenticator is **entitlement**: fac01 ships ``users_usage_detail
{max: 5}`` unlicensed, and the sixth user is simply refused authentication — a
cliff that no CPU or memory series would ever show. Licence headroom and the
FortiToken pools are therefore this product's answer to "how much is it
carrying", and both come from ONE ``GET /api/v1/systeminfo/`` (measured at
15-50 ms).

What is deliberately NOT split: the storage (``monitor_probe`` /
``monitor_sample``), the runner (``services.deep_monitor.run_probe``) and the
``deep_monitor`` scheduled action, which sweeps both pages every three minutes.
Two runners would mean two sweeps and two sets of samples for the same box.

The daemon-restart check (``proxyd``, PID-set fingerprint) stays in Deep
monitors: no endpoint on FortiWeb exposes process state — 100+ non-cmdb paths
enumerated from the GUI bundle, none of them — so that check has to be CLI and
remains the authoritative restart signal.
"""
from __future__ import annotations

from flask import Blueprint

from ..services import jobs as jobsvc  # noqa: F401  (tests patch this handle)
from . import monitor_probes as mp

bp = Blueprint('service_monitor', __name__, url_prefix='/observability/monitoring/services')

# Owned kinds = the REST-telemetry set, straight from the service module.
KINDS = tuple(mp.dm.API_KINDS)

SPEC = mp.PageSpec(
    key="service_monitor",
    title="Service Monitor",
    icon="bi-speedometer2",
    kinds=KINDS,
    template='monitoring/services.html',
    discover=('api',),
    blurb=(
        "How much is each service actually carrying? On FortiWeb: concurrent "
        "sessions, HTTP throughput and transaction volume, box-wide and per "
        "server policy. On FortiADC: sessions, throughput and back-end health "
        "per virtual server. On FortiAuthenticator: how much of the <b>licence</b> "
        "and of the <b>FortiToken pools</b> is consumed — an identity appliance "
        "runs out of entitlement, not of bandwidth. All of it over the "
        "appliance's REST monitor API: no SSH, and no dependency on the config "
        "API, so these keep reporting on a device whose <em>cmdb</em> is "
        "licence-locked."
        "<br><br><b>One probe per service does not scale, and Collection "
        "already covers these signals.</b> A scrape target reads every policy "
        "on a device in a single call; a probe reads one. At a few hundred "
        "services the probe shape is thousands of rows and thousands of calls "
        "per sweep. These probes are kept because they are the only thing that "
        "<em>grades</em> — Collection publishes numbers and nothing turns a "
        "number into warn/crit, so retiring them today would delete the "
        "\u201cevery backend behind this policy is down\u201d signal from "
        "Fleet health. Prefer <b>Analytics &rarr; Service drill-down</b> for "
        "anything you only need to look at."),
    footnote=(
        "Every kind here is a REST call: <code>system/status.systemresource</code> "
        "for box sessions and connection rate, <code>policy/policystatus</code> "
        "for per-policy sessions, latency and backend health, "
        "<code>policy/policytraffic</code> for throughput (60 one-second samples "
        "per run — a sampling window, not full coverage, which is why throughput "
        "is graded on the window <b>peak</b>) and "
        "<code>system/status.httptransactions</code> for request volume — FortiWeb "
        "only. On FortiADC, <code>status_history/vs_status</code> per virtual "
        "server (a mean over the device's last 10 seconds) and the health of "
        "each pool member. On FortiAuthenticator, <b>licence headroom</b> and the "
        "<b>FortiToken pools</b> both read one <code>/api/v1/systeminfo/</code> "
        "call and are graded on <b>percent consumed</b>, the same direction as "
        "every other threshold in the product; a counter with no ceiling and a "
        "token pool with nothing imported are reported <b>unknown</b>, never "
        "healthy. Thresholds are absolute, and 0 disables that level. Whether the "
        "<code>proxyd</code> daemon has restarted is <em>not</em> answerable over "
        "the API — that check lives in <b>Deep monitors</b> and reads the PID set "
        "over the read-only CLI."),
    job_label="service_monitor",
    # Traffic cards per appliance + the per-policy drill-down. Only this page
    # owns kinds whose payloads carry the policy row, the pool members and the
    # throughput stats those views consolidate.
    rollup=True,
)

mp.attach(bp, SPEC)
