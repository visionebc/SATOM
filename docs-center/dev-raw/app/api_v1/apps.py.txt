"""/api/v1/apps — run a Plugin Studio app from outside, and read what it did.

Until 2026-10-24 an app ran only from its page. This door is as narrow as the
Run button, and narrower in one respect:

* ``GET /apps`` lists the apps the token's OWNER may use in the token's ADOM
  (``services.studio_apps.can_use`` / ``shown_in``, the console's own rules),
  each with its form fields and whether the token may run it (``granted``).
* ``POST /apps/<slug>/run`` runs the PUBLISHED version of an app GRANTED to
  the token (``services.token_grants``: one grant per app, bound to the
  version an administrator approved; publish a different version and the
  grant pauses until it is re-approved). ``armed`` defaults to **false**: an
  unarmed run records its write steps instead of executing them, and
  ``armed: true`` needs the explicit ``app_arm`` capability on top of the
  ``write`` scope. From the console a published app always runs armed; a
  machine with nobody at the screen does not get that default.
* ``GET /apps/<slug>/runs/<id>`` returns the run (it runs in the background;
  poll it). ``GET /app-runs/<id>`` is the same answer at the address all the
  apps shared until 2027-01-01.

Everything of one app is below ``/apps/<slug>/``, so a device in front can give
each app its own rule, and ``services.plugin_api`` can count each one.

A person's OWN token (``services.own_tokens``, issued by ``POST /token``) needs
no grant: it reaches the apps its owner may use at that moment, in any ADOM the
person works in, and arms only the apps whose access allows it
(``access.api_write``).

An app the owner may not use, of another ADOM, a script app or a missing one
are the same 404: its name is not the caller's to learn.
"""
from __future__ import annotations

from flask import g, jsonify, request

from ..extensions import limiter, real_client_ip
from ..models import db
from ..models_studio import StudioApp, StudioAppRun
from ..services import api_gateway as GW
from ..services import own_tokens as OT
from ..services import plugin_api as PA
from ..services import studio_apps as SA
from ..services import token_grants as TG
from ..services.audit import log_action
from . import bp
from .auth import audit_extra, declares_capability, rate_key, token_required


def _err(status: int, code: str, message: str, **extra):
    body = {"error": code, "message": message}
    body.update(extra)
    return jsonify(body), status


def _owner():
    return getattr(g, "api_token_owner", None)


def _product() -> str:
    return getattr(g, "product", "") or ""


def _reachable(a) -> bool:
    """The console's rules for the token's owner, in the token's ADOM."""
    if a is None or a.kind != "flow" or not SA.can_use(_owner(), a):
        return False
    if g.api_token.is_own:
        return OT.run_product(_owner(), a) is not None
    return SA.shown_in(a, _product())


def _may_arm(a) -> tuple[bool, str, str]:
    if not g.api_token.is_own:
        return g.api_token.authorize_object("app_arm")
    return (a.access["api_write"], "capability_denied",
            "From the API this app only rehearses. An administrator can allow it to "
            "write (Plugin Studio > the app > Settings).")


def _grant_state(a) -> str:
    if g.api_token.is_own:
        return "yes"
    ok, code, _msg = TG.authorize(g.api_token, "app", a)
    return "yes" if ok else ("paused" if code == "grant_paused" else "no")


def _field(f: dict) -> dict:
    """What a caller needs to fill one input (services.studio_docs_rules.api_field:
    the same description the app's API page in the Documentation Center shows)."""
    from ..services.studio_docs_rules import api_field
    return api_field(f)


def _fields(a) -> list[dict]:
    return [_field(f) for f in (a.published or {}).get("fields") or []]


def _app_json(a) -> dict:
    return {"slug": a.slug, "name": a.name, "description": a.description or "",
            "version": int((a.published or {}).get("version") or 0),
            "enabled": bool(a.enabled),
            "published": a.status == "published" and bool(a.published),
            "fields": _fields(a), "granted": _grant_state(a), "may_arm": _may_arm(a)[0]}


@bp.after_request
def _count(response):
    PA.count(response)
    return response


def _slug() -> str:
    return str((request.view_args or {}).get("slug") or "")


@bp.route("/token", methods=["POST"])
@limiter.limit("5 per minute", key_func=real_client_ip)
def own_token():
    """Get or renew your own token: user name, password and, if you have one, the second factor.

    Body: ``{"username": "", "password": "", "code": "", "name": ""}``. ``code``
    is the second factor; ``name`` tells your programs apart. The token lives 7
    days and reaches only ``/apps`` and ``/app-runs``. To renew it call this
    again: the previous token of the same name stops 5 minutes later.

    Responses:
        201: ``{"token", "token_type", "name", "expires_at", "expires_in"}``. The token is shown only here.
        400: The body is not what is described above.
        401: ``invalid_credentials``, ``code_required`` or ``invalid_code``.
        403: ``locked``, ``account_disabled`` or ``address_not_allowed``.
        409: ``too_many_tokens``.
        429: More than 5 calls in a minute from one address.
        503: This node cannot write (a standby).
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _err(400, "bad_request", "The body must be a JSON object.")
    try:
        tok, plaintext = OT.issue(body.get("username", ""), body.get("password", ""),
                                  body.get("code", ""), body.get("name", ""),
                                  address=real_client_ip())
    except OT.Refused as exc:
        return _err(exc.status, exc.code, str(exc))
    resp = jsonify({"token": plaintext, "token_type": "Bearer", "name": tok.name,
                    "expires_at": tok.expires_at.isoformat(timespec="seconds") + "Z",
                    "expires_in": OT.DAYS * 86400})
    resp.headers["Cache-Control"] = "no-store"
    return resp, 201


#: The document (api_v1.openapi) says this route takes no token.
own_token.api_public = True


@bp.route("/apps", methods=["GET"])
@token_required("read")
@declares_capability("own_apps")
def apps_list():
    """The apps the token's owner may use in the token's ADOM.

    Responses: 200 ``{"apps": [...]}``.
    """
    rows = [a for a in StudioApp.query.order_by(StudioApp.name.asc()).all()
            if _reachable(a) and a.published]
    return jsonify({"apps": [_app_json(a) for a in rows]})


@bp.route("/apps/<slug>", methods=["GET"])
@token_required("read")
@declares_capability("own_apps")
def apps_get(slug):
    """One app: its form fields and what this token may do with it.

    Responses: 200 the app, as in ``GET /apps``; 404.
    """
    a = SA.get(slug)
    if not _reachable(a) or not a.published:
        return _err(404, "not_found", "No such app.")
    return jsonify(_app_json(a))


@bp.route("/apps/<slug>/run", methods=["POST"])
@limiter.limit(lambda: "%d/minute" % GW.plugin_limit(_slug(), "runs"),
               key_func=lambda: "%s|%s" % (rate_key(), _slug()))
@token_required("write")
@declares_capability("app_arm", "own_apps")
def apps_run(slug):
    """Run a granted app's published version. Body: ``{"inputs": {}, "armed": bool}``.

    ``armed`` defaults to false (write steps are recorded, not executed).
    ``armed: true`` needs the explicit ``app_arm`` capability; for a person's
    own token, an app that allows it (``may_arm``).
    Responses: 202 the run (poll ``status_url``); 400 bad inputs; 403
    ``not_granted`` / ``grant_paused`` / ``capability_denied``; 404; 409
    ``disabled`` / ``unpublished``.
    """
    a = SA.get(slug)
    if not _reachable(a):
        return _err(404, "not_found", "No such app.")
    if not a.enabled:
        return _err(409, "disabled", "This app is disabled.")
    if a.status != "published" or not a.published:
        return _err(409, "unpublished", "This app has no published version.")
    tok = g.api_token
    if not tok.is_own:
        ok, code, msg = TG.authorize(tok, "app", a)
        if not ok:
            return _err(403, code, msg)
    body = request.get_json(silent=True)
    if body is None:
        body = {}
    inputs = (body.get("inputs") or {}) if isinstance(body, dict) else None
    if not isinstance(inputs, dict):
        return _err(400, "bad_request", "The body must be a JSON object; 'inputs' an object.")
    armed = bool(body.get("armed", False))
    if armed:
        ok, code, msg = _may_arm(a)
        if not ok:
            return _err(403, code, msg)
    try:
        run = SA.start_run(a, user=_owner(),
                           product=OT.run_product(_owner(), a) if tok.is_own else _product(),
                           raw_inputs=inputs, rehearsal=not armed,
                           via="api", address=real_client_ip())
    except SA.AppError as exc:
        return _err(400, "app_error", str(exc))
    log_action("studio.app.run", target=a.slug,
               extra=audit_extra(run=run.id, version=run.version, armed=run.armed))
    return jsonify({"id": run.id, "app": a.slug, "version": run.version,
                    "armed": bool(run.armed), "status": run.status,
                    "status_url": "/api/v1/apps/%s/runs/%d" % (a.slug, run.id)}), 202


@bp.route("/apps/<slug>/runs/<int:id>", methods=["GET"])
@token_required("read")
@declares_capability("own_apps")
def apps_run_get(slug, id):
    """One run of this app: status, inputs (passwords masked), outputs and steps.

    Responses: 200 the run; 404 when it is not a run of this app, or the
    token's owner cannot see it.
    """
    return _run(id, slug)


@bp.route("/app-runs/<int:id>", methods=["GET"])
@token_required("read")
@declares_capability("own_apps")
def app_runs_get(id):
    """The same as ``GET /apps/<slug>/runs/<id>``, without the name of the app.

    Kept for the programs that use it. Closed through the API Gateway when each
    plugin has its own rule there.
    Responses: 200 the run; 404 when the token's owner cannot see it.
    """
    return _run(id)


def _run(id: int, slug: str = ""):
    run = db.session.get(StudioAppRun, id)
    if run is None or not SA.may_see_run(_owner(), run):
        return _err(404, "not_found", "No such run.")
    a = db.session.get(StudioApp, run.app_id)
    if not _reachable(a) or run.version == 0 or (slug and a.slug != slug):
        return _err(404, "not_found", "No such run.")
    run = SA.refresh_stale(run)
    out = SA.run_json(run, a, _owner())
    out.pop("actions", None)  # the console's buttons; not callable from here
    out.pop("layout", None)
    out["app"] = a.slug
    return jsonify(out)
