"""Dry-run preview + canary fleet-apply runner over ``FortiWebOps``.

The mandatory discipline for any fleet config push: **preview (dry-run) across
all targets**, then **apply for real with a canary** — the canary device runs
first and, if it fails, the rest are skipped. Mirrors the desktop ``BulkRunner``.

Cooperative Stop: when the apply runs as a background job, a Stop request is seen
at *item* and *device* boundaries (never mid-write). A device caught mid-change
returns a ``committed`` record of the writes that already landed (so the user can
review / roll them back explicitly); devices not yet started never run. We do NOT
auto-rewrite the fleet on Stop — a fleet write is never blind.
"""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, unquote

from ..models import Appliance
from . import object_refresh, secret_mask
from .fortiweb_ops import FortiWebOps, OpResult

_MAX_WORKERS = 8


def iter_push_items(body) -> list[dict]:
    """Flatten a template/profile body into ordered push items (sub-objects first).

    Each item = ``{action, endpoint, mkey, data}``. A node may carry
    ``subobjects: [...]`` which are emitted BEFORE their parent (dependency
    order), so referenced objects exist before the object that references them.
    """
    items: list[dict] = []

    def _walk(node: dict) -> None:
        for sub in node.get("subobjects", []) or []:
            if isinstance(sub, dict):
                _walk(sub)
        if node.get("endpoint"):
            items.append({
                "action": node.get("action", "create"),
                "endpoint": node["endpoint"],
                "mkey": node.get("mkey"),
                "data": node.get("data", {}),
            })

    if isinstance(body, dict):
        _walk(body)
    elif isinstance(body, list):
        for n in body:
            if isinstance(n, dict):
                _walk(n)
    return items


def _ensure(ops, it, dry_run):
    """Make the device hold ``it``, whatever it holds now; what it already holds
    is not written again. ``ensure``: a setting (no ``mkey``) or a named object
    is updated, or created when it is missing. ``ensure_row``: a sub-table row
    (no name of its own) is added unless the table has it; rows are never removed."""
    row = it["action"] == "ensure_row"
    ep, name, data = it["endpoint"], it.get("mkey"), it.get("data", {})
    if dry_run:
        r = ops.preview("create" if row else "update", ep, name, data)
        r["request"]["method"] = ("POST if missing" if row else
                                  "PUT or POST" if name else "PUT if different")
        return r

    def _unread(what):
        return OpResult(ok=False, action=it["action"], endpoint=ep, mkey=name, dry_run=False,
                        request=None, before=None, after=None,
                        error="could not read %s on the device; nothing was written" % what)
    try:
        client = ops.client
    except Exception as exc:  # noqa: BLE001 — no client: nothing read, nothing written
        return _unread("%s (%s)" % (ep, exc))
    key = None
    if row:
        # The parent is named; the device may number it (SNMP community hosts).
        base, _q, query = ep.partition("?mkey=")
        if query:
            parent, _obj = object_refresh.find(client, base.rsplit("/", 1)[0], unquote(query))
            if not parent:
                return _unread('"%s"' % unquote(query))
            ep = "%s?mkey=%s" % (base, quote(parent, safe=""))
        held = object_refresh._read(client, ep)
    elif name:
        key, held = object_refresh.find(client, ep, name)
        if key is None:
            return _unread('"%s"' % name)
    else:
        held = object_refresh._read(client, ep)
    if held is None and key != "":
        return _unread(ep)
    if object_refresh.has_row(held if isinstance(held, list) else [held], data):
        return OpResult(ok=True, action="unchanged", endpoint=ep, mkey=name, dry_run=False,
                        request=None, before=None, after=data, error="",
                        verify={"verdict": object_refresh.VERIFIED})
    if row:
        return ops.create(ep, data, dry_run=False)
    if key == "":
        fields = data["data"] if isinstance(data.get("data"), dict) else data
        return ops.create(ep, {"data": {"name": name, **fields}}, dry_run=False)
    return ops.update(ep, key, data, dry_run=False)


def _run_one(appliance, items, dry_run, *, job_id=None, skips=None) -> dict:
    """Apply ``items`` to one device serially. When ``job_id`` is given (a real
    background apply), a pending Stop is checked *before each item* — the current
    in-flight write completes, then the device stops and reports what it had
    already committed (``committed``), so the mid-change is never silent.

    ``skips`` = ``{endpoint: [field]}`` for THIS device: fields its exact build
    does not have (``services.build_compat``). They are stripped from the
    payload and reported in ``skipped`` — the operator was told at preview, and
    the device result says it again rather than letting a 200 drop them."""
    from . import gui_system
    from . import jobs as jobsvc  # local import — jobs must not import bulk

    skipped: list = []
    if skips:
        from .build_compat import strip_skipped
        items, skipped = strip_skipped(items, skips,
                                       getattr(appliance, "kind", "") or "fortiweb")
    ops = FortiWebOps(appliance)
    results = []
    committed: list[dict] = []
    cancelled = False
    for it in items:
        if job_id and not dry_run and jobsvc.is_cancel_requested(job_id):
            cancelled = True
            break
        action = it.get("action", "create")
        if action == "create":
            r = ops.create(it["endpoint"], it.get("data", {}), mkey=it.get("mkey"), dry_run=dry_run)
        elif action == "update":
            r = ops.update(it["endpoint"], it.get("mkey"), it.get("data", {}), dry_run=dry_run)
        elif action == "delete":
            r = ops.delete(it["endpoint"], it.get("mkey"), dry_run=dry_run)
        elif action in ("ensure", "ensure_row"):
            r = (gui_system.ensure(appliance, it, dry_run)
                 if getattr(appliance, "kind", "") in gui_system.PRODUCTS
                 else _ensure(ops, it, dry_run))
        else:
            r = {"ok": False, "error": f"unknown action {action}", "endpoint": it.get("endpoint")}
        if not dry_run:
            # Accepted is not applied: a write the re-read does not show fails
            # here, with the value the device kept (object_refresh).
            object_refresh.enforce(r)
        results.append(r)
        if not dry_run and _res_ok(r):
            # A real write that landed — record it as mid-change context (the
            # before-state is already persisted by FortiWebOps in ChangeHistory).
            committed.append({"endpoint": it.get("endpoint"),
                              "mkey": it.get("mkey"), "action": action})
        if not _res_ok(r) and not dry_run:
            break  # stop this device on the first real failure
    return {
        "appliance_id": getattr(appliance, "id", None),
        "appliance": getattr(appliance, "name", ""),
        "ok": all(_res_ok(r) for r in results) if results else True,
        "cancelled": cancelled,
        "committed": committed,
        "results": results,
        "skipped": skipped,
        # Landed, but the re-read could not compare anything: reported only.
        "unverified": sum(1 for r in results if _res_ok(r)
                          and object_refresh.verdict_of(r) == object_refresh.UNVERIFIED),
    }


def _res_ok(r) -> bool:
    """``OpResult`` is a dataclass with ``.ok``; the unknown-action branch is a
    plain dict with ``ok``. Read either."""
    ok = getattr(r, "ok", None)
    return bool(ok if ok is not None else (r.get("ok") if isinstance(r, dict) else False))


def start_apply_job(flask_app, *, title: str, items: list[dict],
                    device_ids, by: str, meta: dict | None = None,
                    canary: int = 1, audit_action: str = "bulk.apply",
                    audit_target: str = "", skips: dict | None = None,
                    items_by_device: dict | None = None, on_done=None) -> dict:
    """Launch a canary-gated fleet apply as a background job (services.jobs).

    Fleet writes must not run inside an HTTP request: with a large fleet the
    rollout outlives any gunicorn/proxy timeout and a dropped connection would
    kill it midway. The job survives the request, reports per-device progress
    to the toast dock, is **Stoppable** (cooperative — halts between devices/
    items), and writes the completion audit row itself.

    The job state file (``data/jobs``, copied to the standby) holds the result
    with every secret value masked (``services.secret_mask``): the payloads in
    it may carry a password typed at apply time. ``on_done(job_id, summary)``
    runs in the worker after the job is finished (Mass Deploy history).
    Returns the created job dict (poll ``/jobs/<id>``)."""
    from . import jobs

    job = jobs.create_job("bulk_apply", title, by=by, meta=meta or {},
                          cancelable=True)

    def _worker(app, job_id):
        with app.app_context():
            def _cb(done, total, name):
                pct = int(done * 100 / max(1, total))
                jobs.set_progress(job_id, pct, f"{name} — {done}/{total} device(s)")

            result = BulkRunner(items, skips=skips,
                                items_by_device=items_by_device).apply(device_ids, canary=canary,
                                             progress_cb=_cb, job_id=job_id)
            runs = (result.get("canary") or []) + (result.get("rest") or [])
            ok_count = sum(1 for r in runs if r.get("ok"))
            mid_change = [{"appliance": r.get("appliance"),
                           "committed": r.get("committed") or []}
                          for r in runs
                          if r.get("cancelled") and (r.get("committed") or [])]
            summary = {
                "aborted": bool(result.get("aborted")),
                "cancelled": bool(result.get("cancelled")),
                "ok": ok_count, "total": len(runs),
                "devices": [{"appliance": r.get("appliance"),
                             "ok": bool(r.get("ok")),
                             "cancelled": bool(r.get("cancelled"))} for r in runs],
                "mid_change": mid_change,
                "unverified": sum(int(r.get("unverified") or 0) for r in runs),
                "detail": secret_mask.mask(result),
            }
            try:
                from .audit import log_action
                log_action(audit_action, target=audit_target,
                           detail=f"by={by} devices={device_ids} "
                                  f"items={len(items)} "
                                  f"aborted={summary['aborted']} "
                                  f"cancelled={summary['cancelled']} "
                                  f"ok={ok_count}/{len(runs)}")
            except Exception:  # noqa: BLE001 — audit is best-effort here
                app.logger.exception("bulk apply audit write failed")

            if summary["cancelled"]:
                touched = sum(len(m["committed"]) for m in mid_change)
                jobs.finish_cancelled(
                    job_id,
                    message=(f"Stopped — {ok_count}/{len(runs)} device(s) fully "
                             f"applied; {len(mid_change)} left mid-change "
                             f"({touched} write(s) to review)"),
                    result=summary)
            elif summary["aborted"]:
                jobs.update_job(job_id, result=summary)
                jobs.finish_error(
                    job_id, f"Aborted — canary device failed "
                            f"({ok_count}/{len(runs)} ok)")
            elif ok_count < len(runs):
                jobs.update_job(job_id, result=summary)
                jobs.finish_error(
                    job_id, f"Completed with failures — "
                            f"{ok_count}/{len(runs)} device(s) ok")
            else:
                unv = summary["unverified"]
                jobs.finish_success(
                    job_id,
                    message=(f"Applied to {ok_count}/{len(runs)} device(s)"
                             + (f" — {unv} write(s) not verified on the device "
                                "(re-read failed)" if unv else
                                " — verified on the device")),
                    result=summary)
            if on_done is not None:
                try:
                    on_done(job_id, summary)
                except Exception:  # noqa: BLE001 — history is best-effort
                    app.logger.exception("bulk apply on_done failed")

    jobs.run_async(flask_app, job["id"], _worker, check={"ids": list(device_ids)})
    return job


class BulkRunner:
    def __init__(self, items: list[dict], skips: dict | None = None,
                 items_by_device: dict | None = None):
        """``skips`` = ``{appliance_id: {endpoint: [field]}}`` — per-device fields
        the build check said that device's build does not have."""
        self.items = items
        # {appliance_id: items} — a body rendered with one device's binding
        # variables (services.template_bindings); every other device gets
        # ``items``.
        self.items_by_device = {int(k): v for k, v in (items_by_device or {}).items()}
        self.skips = {int(k): v for k, v in (skips or {}).items()
                      if str(k).lstrip("-").isdigit()}

    def _items_for(self, d):
        return self.items_by_device.get(getattr(d, "id", None), self.items)

    def _skips_for(self, d):
        return self.skips.get(getattr(d, "id", None)) or None

    def _appliances(self, device_ids):
        # Explicit ids only. An empty list used to mean "every appliance in
        # the table" -- other ADOMs and maintenance devices included, because a
        # background job has no user to scope by. Callers resolve the visible
        # set while they still have the request and pass it in.
        if not device_ids:
            return []
        rows = Appliance.query.filter(Appliance.id.in_(device_ids)).all()
        # IN (...) returns rows in no particular order; the caller's order is
        # the contract (the FIRST selected device is the canary).
        pos = {}
        for i, d in enumerate(device_ids):
            try:
                pos.setdefault(int(d), i)
            except (TypeError, ValueError):
                continue
        return sorted(rows, key=lambda a: pos.get(a.id, len(pos)))

    def preview(self, device_ids) -> list[dict]:
        """Dry-run across all targets — pure, no device contact."""
        return [_run_one(d, self._items_for(d), dry_run=True, skips=self._skips_for(d))
                for d in self._appliances(device_ids)]

    def apply(self, device_ids, canary: int = 1, progress_cb=None,
              job_id=None) -> dict:
        """Canary subset first (real writes); abort the rest if the canary fails.

        ``progress_cb(done, total, device_name)`` — optional, called after each
        device finishes, so a background job can report live progress. It must
        never raise into the rollout (guarded).

        ``job_id`` — when set, a Stop request (``jobs.request_cancel``) halts the
        rollout at device/item boundaries: the current device's in-flight write
        finishes, then no further items/devices start. Returns with
        ``cancelled=True`` and each mid-change device's ``committed`` record."""
        from . import jobs as jobsvc

        devs = self._appliances(device_ids)
        if not devs:
            return {"canary": [], "rest": [], "aborted": False, "cancelled": False}

        total = len(devs)
        done_count = 0
        cb_lock = threading.Lock()

        def _cancelled() -> bool:
            return bool(job_id and jobsvc.is_cancel_requested(job_id))

        def _tick(name: str) -> None:
            nonlocal done_count
            if progress_cb is None:
                return
            with cb_lock:
                done_count += 1
                try:
                    progress_cb(done_count, total, name)
                except Exception:  # noqa: BLE001 — progress must never sink a rollout
                    pass

        def _run_and_tick(d):
            # Pool threads do not inherit the job binding (jobs.note_write).
            with jobsvc.bound(job_id):
                r = _run_one(d, self._items_for(d), dry_run=False, job_id=job_id,
                             skips=self._skips_for(d))
            _tick(r.get("appliance") or "")
            return r

        canary = max(1, canary)
        canary_devs, rest_devs = devs[:canary], devs[canary:]

        # Stop requested before we even touched a box — nothing ran.
        if _cancelled():
            return {"canary": [], "rest": [], "aborted": False, "cancelled": True}

        canary_res = [_run_and_tick(d) for d in canary_devs]
        if any(r.get("cancelled") for r in canary_res) or _cancelled():
            return {"canary": canary_res, "rest": [], "aborted": False,
                    "cancelled": True}
        if not all(r["ok"] for r in canary_res):
            return {"canary": canary_res, "rest": [], "aborted": True,
                    "cancelled": False}

        rest_res = []
        if rest_devs:
            # Each device self-checks the Stop flag at its item boundary, so a
            # device the pool hasn't reached yet exits immediately with no writes.
            with ThreadPoolExecutor(max_workers=min(_MAX_WORKERS, len(rest_devs))) as ex:
                rest_res = list(ex.map(_run_and_tick, rest_devs))
        cancelled = _cancelled() or any(r.get("cancelled") for r in rest_res)
        return {"canary": canary_res, "rest": rest_res, "aborted": False,
                "cancelled": cancelled}
