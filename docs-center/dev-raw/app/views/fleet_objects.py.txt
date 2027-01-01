"""Fleet objects — fleet-wide FortiWeb object browser (read-only).

Web port of the desktop ``settings_page._fleet_objects_page``. Unlike the
desktop (which reads a local object cache), this view reads the objects
**DB-first** from the local Postgres source of truth (device_objects) — the
appliance is touched only by an explicit refresh / the Automation device_sync
action, never on a page load. See ``app/services/fleet_objects.py``.

Routes
  GET /fleet-objects?type=server_policy|wpp|server_pool|search&q=...
      → the 4-mode browser. Typed modes show an aggregated table with a Device
        column + filter dropdowns; ``search`` is a generic any-field search.
  GET /fleet-objects?...&format=csv
      → the current view as a CSV download.

Read-only: ``@login_required`` only, no special permission.
"""
from flask import Blueprint, Response, render_template, request, url_for
from flask_login import login_required
from ..auth.decorators import require_permission

from ..services import fleet_objects as svc

bp = Blueprint('fleet_objects', __name__, url_prefix='/fleet-objects')


@bp.route('/')
@login_required
@require_permission('protection.view')
def index():
    # --- mode + query params --------------------------------------------
    type_key = request.args.get('type') or svc.DEFAULT_TYPE
    if type_key not in svc.TYPES:
        type_key = svc.DEFAULT_TYPE
    spec = svc.TYPES[type_key]
    is_search = bool(spec.get('search'))
    q = (request.args.get('q') or '').strip()
    fmt = (request.args.get('format') or '').strip().lower()

    columns = svc.columns_for(type_key)
    col_keys = [k for k, _ in columns]
    # SI-0037: one filter per column (Build keeps its exact pick of the builds
    # the fleet runs) and every column sortable. All of it is done HERE, on the
    # rows the server holds -- the CSV is the same view, never a browser overlay.
    filter_keys = [k for k in col_keys if k != 'build']
    selected: dict[str, str] = {}
    for fkey in filter_keys:
        val = (request.args.get('f_' + fkey) or '').strip()
        if val:
            selected[fkey] = val
    sort_key = request.args.get('sort') if request.args.get('sort') in col_keys else ''
    sort_desc = request.args.get('dir') == 'desc'

    # The Build filter is server-side like the others: the rows are cut here,
    # never hidden by the browser. Options are the builds the fleet runs.
    build_options = svc.fleet_builds()
    build_sel = (request.args.get('f_build') or '').strip()

    # --- aggregation from the local store ----------------------------------
    if is_search:
        all_rows, errors = svc.collect_search(q, build=build_sel)
        rows = svc.apply_filters(all_rows, selected, '', columns)
    else:
        all_rows, errors = svc.collect_objects(type_key)
        if build_sel:
            all_rows_b = [r for r in all_rows if r.get('build', '') == build_sel]
        else:
            all_rows_b = all_rows
        rows = svc.apply_filters(all_rows_b, selected, q, columns)
    total = len(all_rows)
    # Each column offers the values of the rows shown, so the filters narrow
    # one another and a filtered-out value is never offered (or sent).
    filter_options = svc.distinct_values(rows, filter_keys)
    if sort_key:
        rows = svc.sort_rows(rows, sort_key, sort_desc)

    shown = len(rows)

    # --- CSV export of the current view ---------------------------------
    if fmt == 'csv':
        csv_text = svc.to_csv(columns, rows)
        filename = 'fleet_objects_%s.csv' % type_key
        return Response(
            csv_text,
            mimetype='text/csv',
            headers={'Content-Disposition': 'attachment; filename=%s' % filename},
        )

    # Args that reproduce the current view (used by the CSV link + GET form).
    query_args: dict[str, str] = {'type': type_key}
    if q:
        query_args['q'] = q
    for fkey, val in selected.items():
        query_args['f_' + fkey] = val
    if build_sel:
        query_args['f_build'] = build_sel
    if sort_key:
        query_args['sort'] = sort_key
        if sort_desc:
            query_args['dir'] = 'desc'
    # A header click sorts by that column; a second click on it reverses.
    sort_links = {}
    for ckey in col_keys:
        args = {k: v for k, v in query_args.items() if k not in ('sort', 'dir')}
        args['sort'] = ckey
        if ckey == sort_key and not sort_desc:
            args['dir'] = 'desc'
        sort_links[ckey] = url_for('fleet_objects.index', **args)

    return render_template(
        'fleet_objects/index.html',
        type_key=type_key,
        spec=spec,
        is_search=is_search,
        type_choices=svc.type_choices(),
        columns=columns,
        rows=rows,
        errors=errors,
        q=q,
        filter_keys=filter_keys,
        sort_key=sort_key,
        sort_desc=sort_desc,
        sort_links=sort_links,
        selected=selected,
        filter_options=filter_options,
        build_options=build_options,
        build_sel=build_sel,
        shown=shown,
        total=total,
        query_args=query_args,
    )
