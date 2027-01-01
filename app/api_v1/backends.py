"""/api/v1/backends — the state of the backends, for the status page of one outside server.

* ``GET /api/v1/backends/status`` — each service with a verdict in words and its
  servers: up, down, out for maintenance or not checked.

Three locks, each enough alone:

* the caller's address must be one of the servers in Settings > System > API
  Gateway (``services.api_gateway.gate``, before any token is read);
* the token must hold ``backend_status``, which is CONFINED: it opens nothing else;
* only the services chosen there are listed.
"""
from __future__ import annotations

from flask import g, jsonify

from ..extensions import limiter
from . import bp
from .auth import _err, declares_capability, token_required


@bp.route("/backends/status", methods=["GET"])
@limiter.limit("30 per minute")
@token_required("read")
@declares_capability("backend_status")
def backends_status():
    """State of the backends of the chosen services (status page of an outside server).

    ``services``: ``service``, ``device``, ``state`` (ok, warn, bad, unknown),
    ``text``, ``servers_up``, ``servers_total``, ``servers`` and ``checked_at``
    (UTC). A device is asked at most once a minute; when many services wait,
    the ones asked longest ago come first and the others show their last answer.

    Responses:
        200: the services and a count per state
        403: the address of the caller, or its token, is not allowed
    """
    ok, code, msg = g.api_token.authorize_object("backend_status")
    if not ok:
        return _err(403, code, msg)
    from ..services import status_page
    return jsonify(status_page.document())
