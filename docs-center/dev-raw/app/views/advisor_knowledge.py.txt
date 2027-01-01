"""Scout's skills and knowledge (Settings -> AI -> Scout -> Skills & knowledge).

GET /advisor/knowledge          what Scout can follow and look up (json)
GET /advisor/knowledge/export   the same, whole, as one ZIP

On the ``advisor`` blueprint for the reason given in :mod:`advisor_agents`.
"""
from __future__ import annotations

import io

from flask import jsonify, send_file
from flask_login import login_required

from ..auth.decorators import require_permission
from ..services import scout_export
from ..services.audit import log_action
from .advisor import bp


@bp.route("/knowledge")
@login_required
@require_permission("advisor.configure")
def knowledge():
    return jsonify(scout_export.overview())


@bp.route("/knowledge/export")
@login_required
@require_permission("advisor.configure")
def knowledge_export():
    data, manifest = scout_export.bundle()
    log_action("settings.scout_knowledge_export", "scout",
               {"bytes": len(data), "skills": len(manifest["skills"]), **manifest["knowledge"]})
    return send_file(io.BytesIO(data), mimetype="application/zip", as_attachment=True,
                     download_name="satom-scout-%s-%s.zip" % (
                         manifest["satom_version"], manifest["exported_at"][:10]))
