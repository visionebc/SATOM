"""A person's own API token: they sign in for it, it runs their apps, it ends.

An administrator creates the user and gives them apps. The person gets the
token, on their account page or with ``POST /api/v1/token``, by proving the
same user name, password and second factor as at the sign-in form
(``auth.routes.prove_password``). Nobody else ever sees it.

* It lives :data:`DAYS` days. There is no renewal by token: a program signs in
  again, gets a new token, and the previous one of the same name stops
  :data:`GRACE` later. So a stolen token cannot be kept alive.
* It holds the confined capability ``own_apps``: ``token_required`` lets it
  reach only the routes that declare it. WHICH apps is asked at each call
  (``studio_apps.can_use``), so an app taken away is gone at once.
* It rehearses. It writes for real only in an app whose access says so
  (``access.api_write``, Plugin Studio > app > Settings).
* An administrator may hold the tokens of a user to some addresses. That is
  what protects a password kept in a program: without it, whoever steals the
  password signs in for tokens from anywhere.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta

from ..extensions import db
from ..models_api_token import OWN_APPS, ApiToken, mint_token

DAYS = 7
GRACE = timedelta(minutes=5)
MAX_LIVE = 10
NAME_MAX = 64
K_SOURCES = "api.sources"       # UserSetting, written only from Users


class Refused(Exception):
    """No token: an HTTP status, a code for a program, a sentence for a person."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code = status, code


# --------------------------------------------------------------------------- #
#  addresses                                                                   #
# --------------------------------------------------------------------------- #
def clean_sources(text: str) -> list[str]:
    """Addresses and networks, one per line or separated by commas or spaces.
    ``ValueError`` names the first one that is neither."""
    out = []
    for part in str(text or "").replace(",", " ").split():
        try:
            out.append(str(ipaddress.ip_network(part, strict=False)))
        except ValueError:
            raise ValueError("%s is not an address or a network" % part[:64]) from None
    return list(dict.fromkeys(out))


def sources(user_id: int) -> list[str]:
    from ..models import UserSetting
    return (UserSetting.get(user_id, K_SOURCES) or "").split()


def all_sources() -> dict[int, list[str]]:
    """``{user id: addresses}`` for the Users page."""
    from ..models import UserSetting
    return {r.user_id: (r.value or "").split() for r in UserSetting.query.filter_by(key=K_SOURCES)}


def save_sources(user_id: int, text: str) -> list[str]:
    from ..models import UserSetting
    nets = clean_sources(text)
    UserSetting.set(user_id, K_SOURCES, " ".join(nets))
    return nets


def address_allowed(user_id: int, address: str) -> bool:
    """No list = from anywhere. A list that cannot be read lets nobody in."""
    nets = sources(user_id)
    if not nets:
        return True
    try:
        ip = ipaddress.ip_address(address or "")
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return any(ip in ipaddress.ip_network(n) for n in nets)
    except ValueError:
        return False


# --------------------------------------------------------------------------- #
#  tokens                                                                      #
# --------------------------------------------------------------------------- #
def _query(user_id: int):
    # A confined capability is a token's only one, so the column is exactly this.
    return ApiToken.query.filter_by(owner_user_id=user_id, capabilities='["%s"]' % OWN_APPS)


def of(user) -> list[ApiToken]:
    """The live ones, newest first."""
    return [t for t in _query(user.id).order_by(ApiToken.id.desc()) if t.is_active]


def end_all(user_id: int) -> None:
    """Revoke them all; not committed (``User.set_password``)."""
    _query(user_id).filter_by(revoked=False).update({"revoked": True}, synchronize_session="fetch")


def revoke(user, token_id: int) -> ApiToken | None:
    tok = _query(user.id).filter_by(id=token_id).first()
    if tok is not None:
        tok.revoked = True
        db.session.commit()
    return tok


def issue(username, password, code="", name="", *, address: str):
    """``(token, plaintext)`` for the person who proves this password, or
    :class:`Refused`. The previous token of the same name ends in GRACE."""
    from ..auth import routes as R
    from .audit import log_action
    if not all(isinstance(v, str) for v in (username, password, code, name)):
        raise Refused(400, "bad_request", "username, password, code and name are texts.")
    username, code = username.strip(), code.strip()
    name = name.strip() or "default"
    if not username or not password or len(username) > 128 or len(password) > 1024:
        raise Refused(400, "bad_request", "Send the user name and the password.")
    if len(name) > NAME_MAX:
        raise Refused(400, "bad_request", "The name has at most %d characters." % NAME_MAX)

    user, refused = R.prove_password(username, password)
    if refused == "locked":
        raise Refused(403, "locked", "Too many failed attempts: the account is locked for a while.")
    if refused == "invalid":
        raise Refused(401, "invalid_credentials", "Invalid user name or password.")
    if refused:
        raise Refused(403, "account_disabled", R._inactive_message(user))
    if user.totp_enabled:
        if not code:
            raise Refused(401, "code_required", "This account has a second factor: send its code.")
        if not R.prove_code(user, code):
            log_action("login.2fa_fail", target=user.username, extra={"for": "own token"})
            R._record_failure(user, user.username, datetime.utcnow())
            raise Refused(401, "invalid_code", "Invalid authentication code.")
    R._clear_failures(user)
    if not address_allowed(user.id, address):
        log_action("api_token.own_refused", target=user.username, extra={"address": address})
        raise Refused(403, "address_not_allowed", "This account gets no token from this address.")

    now = datetime.utcnow()
    user.last_login = now       # an account only a program uses is not an unused one
    try:
        old = _query(user.id).filter_by(name=name).all()
        others = [t for t in of(user) if t.name != name]
        if len(others) >= MAX_LIVE:
            raise Refused(409, "too_many_tokens",
                          "This account has %d tokens. Revoke one, or renew one by its name." % len(others))
        for t in old:
            if not t.is_active:
                db.session.delete(t)        # one row per name; the audit log keeps the history
            elif t.expires_at is None or t.expires_at > now + GRACE:
                t.expires_at = now + GRACE
        tok, plaintext = mint_token(name=name, owner=user, scopes=["write"], product="global",
                                    expires_at=now + timedelta(days=DAYS), created_by=user.username,
                                    capabilities=[OWN_APPS])
    except Refused:
        raise
    except Exception:  # noqa: BLE001 -- the standby's database is read-only
        db.session.rollback()
        import logging
        logging.getLogger(__name__).warning("own token not issued", exc_info=True)
        raise Refused(503, "unavailable", "This node cannot issue tokens now. "
                                          "Use the primary node, or try again.") from None
    log_action("api_token.own_create", target="token:%s" % tok.public_id,
               extra={"owner": user.username, "name": name, "renewed": bool(old), "address": address})
    return tok, plaintext


# --------------------------------------------------------------------------- #
#  apps                                                                        #
# --------------------------------------------------------------------------- #
def run_product(user, a) -> str | None:
    """The ADOM a run of *a* executes in, ``None`` when the person works in none
    of the app's. An Apps-only account has no ADOM, as in its portal."""
    from . import product_scope
    from . import studio_apps as SA
    allowed = None if user.is_apps_only else product_scope.adoms_of(user)
    if allowed is None or SA.shown_in(a, "global"):
        return SA.run_product(a, "global")
    return next((k for k in sorted(allowed) if SA.shown_in(a, k)), None)
