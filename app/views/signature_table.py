"""The list of attack signatures of one unit, shared by FortiGate (``fgt.ips_signatures``) and FortiADC
(``adc.signatures``): filters, order, columns, pages and CSV worked out here from what
``services.ips_catalog`` stored, drawn by ``partials/signature_table.html``."""
from __future__ import annotations

from flask import Response, current_app, flash, request
from flask_login import current_user

PAGE = 100
#: what each list can show, and what stays out until the user picks it
COLUMNS = {
    "fgt": ("id", "name", "cve", "severity", "action", "now", "location", "os", "application", "service", "date"),
    "ips": ("id", "name", "cve", "severity", "action", "location", "os", "application", "service"),
    "web": ("id", "name", "cve", "severity", "category", "application", "description"),
}
HIDDEN = {"fgt": ("location", "os", "application"), "ips": ("location", "os", "application"), "web": ("application",)}


def listing(appl, row, endpoint: str, kind: str, setting: str, *, sort: str, fixed: dict | None = None):
    """The context of the table, or the CSV answer when ``?format=csv``. ``kind`` is a key of COLUMNS."""
    from ..models import UserSetting
    from ..services import ips_catalog as ips
    from ..services.fleet_objects import to_csv
    every, family = COLUMNS[kind], "web" if kind == "web" else "ips"
    f = {k: (request.args.get(k) or "").strip() for k in every}
    if request.args.get("columns"):
        cols = [c for c in every if c in request.args.getlist("col")] or list(every[:2])
        UserSetting.set(current_user.id, setting, ",".join(cols))
    else:
        saved = UserSetting.get(current_user.id, setting)
        cols = [c for c in every if (c in saved.split(",") if saved else c not in HIDDEN[kind])]
    sort, desc = request.args.get("sort") or sort, request.args.get("dir") != "asc"
    page, csv = max(1, request.args.get("page", 1, type=int)), request.args.get("format") == "csv"
    found, now, total = [], {}, 0
    if row is not None and row.catalogue:
        q = ips.search(row, f, sort, desc, family)
        if "now" in every:                                      # what the unit does with each one is not in the database
            found = q.all()
            now = ips.in_use(row, found)
            found = [s for s in found if f["now"] in ("", now[s.rule_id])]
            total = len(found)
            found = found if csv else found[(page - 1) * PAGE:page * PAGE]
        else:
            total = q.count()
            found = q.all() if csv else q.limit(PAGE).offset((page - 1) * PAGE).all()
    shown = [{"id": s.rule_id, "name": s.name, "cve": s.cve_list, "severity": s.severity, "action": s.action, "now": now.get(s.rule_id),
              "location": s.location, "os": s.os, "application": s.application, "service": s.service, "date": s.date,
              "category": s.category, "description": s.description, "enabled": s.enabled} for s in found]
    if csv:
        body = to_csv([(c, c) for c in cols], [{**r, "cve": " ".join(r["cve"])} for r in shown])
        return Response(body, mimetype="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="%s-signatures-%d.csv"' % (family, appl.id)})
    fixed = {**(fixed or {}), "device": appl.id if appl else None}
    return {"f": f, "cols": cols, "all_cols": every, "sort": sort, "desc": desc, "shown": shown, "total": total, "page": page,
            "pages": max(1, -(-total // PAGE)), "fixed": fixed, "endpoint": endpoint,
            "args": {**{k: v for k, v in f.items() if v}, **fixed, "sort": sort, "dir": "desc" if desc else "asc"}}


def read_now(ids: list[int], label: str, wanted) -> None:
    """Read these units now, in a background job; read-only on the device."""
    from ..models import Appliance
    from ..services import ips_catalog as ips, jobs as jobsvc
    from ..services.audit import log_action

    def work(app, job_id):
        with app.app_context():
            failed = []
            for n, aid in enumerate(ids):
                a = Appliance.query.filter_by(id=aid).first()
                if a is None:
                    continue
                jobsvc.set_progress(job_id, int(100 * n / len(ids)) or 5, a.name)
                try:
                    ips.collect(a, full=True)
                except Exception as exc:  # noqa: BLE001 — one unit that does not answer never hides the others
                    failed.append("%s: %s" % (a.name, exc))
            if failed:
                jobsvc.finish_error(job_id, "; ".join(failed)[:400])
            else:
                jobsvc.finish_success(job_id, message="%d read" % len(ids), result={"reload": True})
    log_action("ips.read", target=str(wanted or "all"))
    job = jobsvc.create_job("ips_read", label, by=getattr(current_user, "username", "") or "", meta={"ids": ids})
    jobsvc.run_async(current_app._get_current_object(), job["id"], work)
    flash("%s. Follow it in the job dock (bottom right)." % label, "info")
