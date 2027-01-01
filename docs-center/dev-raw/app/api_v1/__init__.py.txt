"""Versioned, token-authenticated third-party API (``/api/v1``).

Separate from the internal ``app.api`` blueprint (which is session-authed and
serves the frontend). This one is CSRF-exempt (tokens carry no CSRF) and every
view authenticates via :func:`app.api_v1.auth.token_required`.
"""
import os

from flask import Blueprint

from ..extensions import csrf, limiter
# Importing the model registers ``api_tokens`` on the metadata so the app
# factory's ``db.create_all()`` provisions the table (Postgres, no migration).
from .. import models_api_token  # noqa: F401

bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")

# Token auth replaces CSRF for this surface.
csrf.exempt(bp)

# Every /api/v1 route, limited per TOKEN (api_v1.auth.rate_key): 25 of the 57
# routes had no limit of their own, so one integration in a loop could take
# the node's whole worker pool. The routes that already carry a stricter
# limit keep it. SATOM_API_RATE_LIMIT in .env changes the ceiling.
API_RATE_LIMIT = os.environ.get("SATOM_API_RATE_LIMIT") or "600 per minute"
limiter.limit(lambda: API_RATE_LIMIT)(bp)

from . import routes  # noqa: E402,F401
# Object-write resources. Imported AFTER ``routes`` so the blueprint-level JSON
# error handlers registered there cover these views too.
from . import waf  # noqa: E402,F401
from . import adc  # noqa: E402,F401
# Read-only: lets another node copy this node's theme (Settings -> Appearance).
from . import ui  # noqa: E402,F401
# Read-only: CPU / memory / disk of the SATOM nodes, now and over time.
from . import system  # noqa: E402,F401
# Sentinel coordination: a peer (VEYRS) tells this SATOM that response is
# delegated, and reads back whether this SATOM's responder is still active.
from . import sentinel  # noqa: E402,F401
# IP blocking (Administrator > Security) and its Cloudflare connection.
from . import security  # noqa: E402,F401
# NAF Intent: templates, baselines and bindings (read; write with the
# template_draft / template_apply capabilities).
from . import intent  # noqa: E402,F401
# NAF Observability: configuration history and diffs, findings, metrics query.
from . import observability  # noqa: E402,F401
# Orchestration: run a granted Plugin Studio app (unarmed by default; armed
# needs app_arm).
from . import apps  # noqa: E402,F401
# Orchestration: outside systems post events that start triggers' automations.
from . import triggers  # noqa: E402,F401
# SATOM Builder: the target snapshot, the rules pack, validate / rehearse /
# import of plugin packages and the trusted publisher keys.
from . import builder  # noqa: E402,F401
# Read-only: FORGE signatures imported / deployed here (FORGE reads it back).
from . import forge  # noqa: E402,F401
# Read-only: the state of the backends for the status page of an outside server.
from . import backends  # noqa: E402,F401
# The OpenAPI document, built from the rules above at request time. Imported
# LAST on purpose: it documents whatever is registered when it is asked.
from . import openapi  # noqa: E402,F401
