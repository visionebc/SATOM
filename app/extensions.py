"""Flask extension singletons — imported by app factory and blueprints."""
from __future__ import annotations

from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_babel import Babel


def real_client_ip() -> str:
    """Rate-limit / access key = the REAL client IP.

    ``request.remote_addr`` is the reverse proxy (always the fleet nginx here),
    so keying limits on it would put every user in ONE bucket — 5 failed logins
    would lock out the whole fleet. X-Forwarded-For is only honoured when the
    direct peer is a trusted proxy (``TRUSTED_PROXIES`` env), and we take the
    last (proxy-appended, non-forgeable) hop so a direct client can't spoof it.
    Falls back to the peer IP — i.e. the old behaviour — if anything is off.

    TWO proxies in a row (fleet edge -> local nginx) append two hops:
    ``<client>, <edge>``. Taking only the last one logged every sign-in through
    the edge as the edge -- one rate-limit bucket and one audit address for
    every operator (found 2026-11-04: 67 ``login`` rows from the edge's address). So
    the walk goes right to left past every hop that is itself a trusted proxy,
    like nginx ``real_ip_recursive``: each of those was appended by a proxy we
    trust, and the first untrusted one is the client. Anything to its left is
    what the client sent and is never read.
    """
    import os
    from flask import request
    # Loopback only by default. A deployment-specific proxy address must be
    # configured (TRUSTED_PROXIES env, set by the installer); shipping one
    # hard-codes somebody else's network into the trust boundary, and on any
    # site whose LAN overlaps that range it hands an unrelated host the right
    # to forge the client IP this function feeds to rate limiting and audit.
    raw = os.environ.get("TRUSTED_PROXIES", "127.0.0.1,::1")
    trusted = {p.strip() for p in raw.split(",") if p.strip()}
    # The API Gateway FortiWeb (Settings > System > API Gateway) is a proxy
    # hop as well: without it every consumer behind the gateway would be one
    # client to rate limiting and audit. Empty while the gateway is off.
    try:
        from .services.api_gateway import trusted_proxies as _gateway_proxies
        trusted |= _gateway_proxies()
    except Exception:  # noqa: BLE001 - never let a settings read break a request
        pass
    peer = request.remote_addr or ""
    xff = request.headers.get("X-Forwarded-For", "")
    if xff and peer in trusted:
        hops = [h.strip() for h in xff.split(",") if h.strip()]
        for hop in reversed(hops):
            if hop not in trusted:
                return hop
        if hops:
            # Every hop is a trusted proxy: the innermost one is the closest
            # thing to a client the chain names.
            return hops[0]
    return peer


#: The one author of the sentence. The flash, the JSON error and the log line
#: all render THIS string, so they cannot drift apart -- two authors of one
#: sentence is how the site footer lost its Docs link.
INSECURE_TRANSPORT_HINT = (
    "This SATOM is served over plain HTTP while its session cookies are marked "
    "Secure, so your browser never returns the session cookie and no password "
    "can be accepted. This is a deployment problem, not a wrong password. "
    "Every SATOM install provisions TLS for itself, so reaching this message "
    "means the HTTPS terminator was bypassed or removed: reach the node over "
    "https://, or re-run deploy/tls-bootstrap.sh (see docs/docker.md)."
)


def client_scheme() -> str:
    """The scheme the BROWSER used -- not the one this process was spoken to.

    A reverse proxy that terminates TLS speaks plain HTTP to the app, so
    ``request.scheme`` reads ``http`` on a perfectly healthy deployment
    (measured behind an HAProxy front end whose backend is plain HTTP). The
    only witness to the client's real scheme is ``X-Forwarded-Proto``.

    This reads that header WITHOUT consulting ``TRUSTED_PROXIES``, on purpose,
    and that is safe because of what the answer is used for: it gates a
    DIAGNOSTIC, never an authorisation, a cookie flag or an audit actor. A
    forged ``X-Forwarded-Proto: https`` can only suppress a warning aimed at
    whoever forged it. Requiring the trust list instead would silence the
    diagnostic on exactly the deployments it exists to describe -- the ones
    whose proxy configuration is wrong.
    """
    from flask import request

    xfp = (request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
    return xfp or request.scheme


def insecure_session_transport() -> bool:
    """True when this request can NEVER carry a session cookie.

    ``SESSION_COOKIE_SECURE`` instructs the browser to withhold the cookie
    from plain-HTTP origins. Serving the app over HTTP with that flag on
    therefore produces a deployment in which *no* login succeeds with *any*
    password: the POST arrives with no session, so there is no CSRF token to
    match, and the CSRF handler bounces back to the login form. The account is
    not even locked out, because the password is never compared.

    Nothing about that looks broken -- unit active, ``/healthz`` 200, login
    page rendering -- which is why it has to be stated rather than inferred.
    It is how the first container development node shipped (2026-08-31).
    """
    from flask import current_app

    if not current_app.config.get("SESSION_COOKIE_SECURE"):
        return False
    return client_scheme() != "https"


db: SQLAlchemy = SQLAlchemy()
migrate: Migrate = Migrate()
login_manager: LoginManager = LoginManager()
csrf: CSRFProtect = CSRFProtect()
def limit_key() -> str:
    """The limiter's key: the API token on ``/api/v1`` (``api_v1.auth.rate_key``
    -- integrations behind one NAT no longer share a bucket, one token spread
    over many hosts no longer escapes it), the client IP everywhere else
    (login and the console keep their per-address limits)."""
    from flask import request
    if request.blueprint == "api_v1":
        from .api_v1.auth import rate_key
        return rate_key()
    return real_client_ip()


limiter: Limiter = Limiter(key_func=limit_key)
# Locale selector is wired in the factory (app/__init__.py), not here:
# it has to read the signed-in user's stored preference, and this module
# must stay importable without the ORM.
babel: Babel = Babel()
