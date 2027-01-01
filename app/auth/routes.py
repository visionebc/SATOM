"""Authentication routes: sign-in (local + external directory), 2FA challenge,
sign-out, password recovery, and the per-user profile page.

Sign-in resolution (see ``services.auth_store`` / ``directory_auth``):

1. A **local** account proves its password against the DB. Local accounts never
   fall through to a directory (protects the seed admin from an AD same-name).
2. Otherwise — a brand-new username, or an existing **external** row — the
   configured directory backend (AD / LDAP / RADIUS) is asked to bind. On
   success the local row is just-in-time provisioned with the global default
   profile (readonly unless changed), created disabled when directory sign-ups
   require approval.
3. Local accounts with **TOTP** enabled get a second-factor challenge before the
   session is established (directory accounts do MFA at the directory).
"""
import time
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from flask import (render_template, redirect, url_for, flash, request, session,
                   current_app, g)
from flask_login import login_user, logout_user, login_required, current_user
from werkzeug.security import check_password_hash, generate_password_hash

from . import bp
from ..models import User, Permission
from ..extensions import db, limiter, real_client_ip
from ..services.audit import log_action
from .password_policy import password_problem
from ..services import settings_store as store
from ..services import user_settings_store as user_store
from ..branding import PRODUCTS as _BRAND_PRODUCTS
from ..services import auth_store, twofa, email_service

# Per-account lockout policy (complements the per-IP rate limit).
LOCKOUT_THRESHOLD = 10
LOCKOUT_WINDOW = timedelta(minutes=15)

#: How long a password-verified sign-in may wait at the 2FA challenge. Without
#: a bound, the half-authenticated session cookie could be replayed to keep
#: guessing codes indefinitely.
PENDING_2FA_TTL = 300  # seconds

_PENDING_2FA_KEYS = ('pending_2fa_user', 'pending_2fa_remember',
                     'pending_2fa_next', 'pending_2fa_at')

#: A real scrypt hash of a throwaway password. An unknown username has no row
#: to check a password against, so without this the response returns before any
#: scrypt work happens and its timing betrays whether the account exists. The
#: failure path spends the same CPU on this hash instead. Computed once at
#: import so every miss costs the same.
_DUMMY_PW_HASH = generate_password_hash('not-a-real-password', method='scrypt')


def _spend_dummy_password_check(password: str) -> None:
    """Burn one scrypt verification so an unknown user is not faster to reject
    than a real one (a login-timing enumeration oracle)."""
    try:
        check_password_hash(_DUMMY_PW_HASH, password or '')
    except Exception:  # noqa: BLE001 — timing side effect only; never fatal
        pass


# ---------------------------------------------------------------------------
# Sign-in
# ---------------------------------------------------------------------------
def _commit_quiet():
    """Best-effort commit — on the read-only HA standby the write is skipped."""
    try:
        db.session.commit()
    except Exception:  # noqa: BLE001 — replica is read-only; login still proceeds
        db.session.rollback()


def _from_veyrs_scanner() -> bool:
    """The request comes from the address VEYRS runs nuclei from, while an
    admin allowed those scans (Settings > Integrations > VEYRS). Fail closed."""
    try:
        from ..services import veyrs_link
        return veyrs_link.is_scanner_ip(real_client_ip())
    except Exception:  # noqa: BLE001 — any doubt: an ordinary client
        return False


def _record_failure(user: User, username: str, now: datetime) -> bool:
    """Count one failed credential (password OR second factor) against the
    per-account lockout. Returns True when this failure locked the account.
    A scan VEYRS was allowed to run is not a guess at anyone's password: its
    failures are logged by the caller but never lock the account."""
    if _from_veyrs_scanner():
        return False
    locked = False
    user.failed_logins = (user.failed_logins or 0) + 1
    if user.failed_logins >= LOCKOUT_THRESHOLD:
        user.locked_until = now + LOCKOUT_WINDOW
        user.failed_logins = 0
        locked = True
        current_app.logger.warning(
            'SECURITY: account LOCKED user=%s ip=%s (%d failures)',
            username, real_client_ip(), LOCKOUT_THRESHOLD)
        log_action('login.lockout', target=username)
    _commit_quiet()
    return locked


def _clear_failures(user: User):
    """A completed sign-in clears any accumulated failure state."""
    if user.failed_logins or user.locked_until:
        user.failed_logins = 0
        user.locked_until = None
        _commit_quiet()


def _clear_pending_2fa():
    for key in _PENDING_2FA_KEYS:
        session.pop(key, None)


def _post_login(user: User, remember: bool):
    """Establish the session + stamp last_login + audit."""
    login_user(user, remember=remember)
    user.last_login = datetime.utcnow()
    _commit_quiet()
    log_action('login', target=user.username,
               extra={'source': user.auth_source or 'local'})


#: Endpoints a post-login redirect must never land on. ``logout`` gets here on
#: its own: hitting /auth/logout when the session is already gone bounces
#: through ``@login_required`` to /auth/login?next=/auth/logout, so honouring
#: ``next`` would sign the user out the instant they signed in - an infinite
#: door. Blocked by RESOLVED PATH, not by substring: a path that merely
#: contains "logout" may be a perfectly good page.
_NEXT_DENY_ENDPOINTS = ('auth.logout',)


def _inactive_message(user) -> str:
    if user.is_pending_approval:
        return ('Your account was imported from the directory but is still '
                'awaiting administrator approval.')
    return 'This account is disabled.'


def _is_safe_next(nxt) -> bool:
    """True only for a same-site, path-only redirect target.

    ``startswith('/')`` alone is not enough: ``?next=/%09/evil.com`` decodes to
    slash, TAB, ``/evil.com`` and passes it, and the tab is stripped when the
    Location header is built (browsers strip it too), leaving the
    protocol-relative ``//evil.com``. Backslashes are normalised to
    slashes by browsers for the same effect. So any control character or
    backslash is refused outright, and what remains must parse with no scheme
    and no host and a path that starts with exactly one slash.
    """
    if not nxt or not isinstance(nxt, str):
        return False
    if any(c == '\\' or ord(c) < 0x20 or ord(c) == 0x7f for c in nxt):
        return False
    try:
        parts = urlsplit(nxt)
    except ValueError:
        return False
    if parts.scheme or parts.netloc:
        return False
    if not parts.path.startswith('/') or parts.path.startswith('//'):
        return False
    denied = {url_for(ep).rstrip('/') for ep in _NEXT_DENY_ENDPOINTS}
    return parts.path.rstrip('/') not in denied


def _safe_next() -> str:
    nxt = request.args.get('next') or request.form.get('next')
    if _is_safe_next(nxt):
        return nxt
    return url_for('index')


def prove_password(username: str, password: str):
    """Check a user name and a password: ``(user, refused)``.

    ``refused`` is '' (proven), 'locked', 'invalid' or 'inactive' (proven, but
    the account is disabled or waits for approval). The ONE place a console
    password is checked: the sign-in form and the personal API tokens
    (services.own_tokens) both ask here, so the lockout, the audit rows and
    the same-time answer for an unknown name cannot differ between them. The
    second factor is the caller's next step (``prove_code``)."""
    user = User.query.filter_by(username=username).first()

    # Per-account lockout: after LOCKOUT_THRESHOLD consecutive failures the
    # account rejects logins for LOCKOUT_MINUTES, regardless of source IP —
    # the IP rate-limit can't stop a distributed guess against one account.
    now = datetime.utcnow()
    if user and user.locked_until and user.locked_until > now:
        current_app.logger.warning(
            'SECURITY: LOCKED account login attempt user=%s ip=%s',
            username, real_client_ip())
        log_action('login.locked_attempt', target=username)
        return user, 'locked'

    # CREDENTIAL FIRST, status after. The disabled/pending message and the
    # scrypt check both used to happen before (or instead of) verifying the
    # password, so an attacker could tell a real-but-disabled account, or
    # simply a real username, apart from a bogus one — by the message or by
    # how fast "invalid" came back. Nothing about the account is revealed
    # here until the password (or directory bind) is proven correct.
    authed = False
    failure_logged = False
    # 0) An account an app's sign-in made is proven ONLY by its own
    # directory connection, through that app (services.app_signin). Here
    # it is an unknown name: same time, same message, no directory bind.
    if user and user.is_app_account:
        _spend_dummy_password_check(password)
        log_action('login.fail', target=(username or '')[:128],
                   extra={'known_user': True, 'reason': 'app account'})
        failure_logged = True
    # 1) Local account → local password only (never fall through to directory).
    elif user and user.is_local:
        if user.check_password(password):
            authed = True
    # 2) New username OR existing external row → directory bind.
    elif auth_store.is_enabled():
        result = auth_store.authenticate_external(username, password)
        if result.get('ok'):
            user = auth_store.provision_external_user(username, result.get('source', 'ldap'))
            authed = bool(user)
        else:
            log_action('login.external_fail', target=username,
                       extra={'detail': result.get('detail', '')})
            failure_logged = True
    else:
        # No local hash to verify (unknown username, or an external row with
        # no directory configured): spend the same scrypt time anyway so the
        # response cannot be used as an account-existence oracle.
        _spend_dummy_password_check(password)

    if not authed:
        # Not against an app account: this door can never let it in, so a
        # failure here must not be able to lock it out of its own app.
        if user is not None and not user.is_app_account:
            _record_failure(user, username, now)
        if not failure_logged:
            # Every failed sign-in leaves a row, not only the one that
            # trips the lockout: nine guesses against an account (or a
            # spray across unknown names) were invisible in the trail.
            extra = {'known_user': user is not None}
            if _from_veyrs_scanner():
                extra['veyrs_scanner'] = True
            log_action('login.fail', target=(username or '')[:128], extra=extra)
        return user, 'invalid'

    # Credential proven. NOW it is safe to reveal that the account is
    # disabled or still awaiting approval — the caller already holds valid
    # credentials, so the message is no longer an enumeration signal. A
    # successful directory bind onto an inactive row lands here too, and is
    # logged as an authorisation stop, never as a credential failure.
    if not user.is_active:
        log_action('login.pending_approval' if user.is_pending_approval
                   else 'login.disabled', target=username)
        return user, 'inactive'
    return user, ''


def prove_code(user: User, code: str) -> str:
    """Check a second factor: 'totp', 'backup_code' or '' (wrong). A code that
    is accepted is spent. Counting the failure is the caller's."""
    secret = twofa.decrypt_secret(user.totp_secret or '')
    # Replay-aware: only a timestep strictly newer than the last one this
    # account accepted is honoured, so a code cannot be reused inside its
    # ~90 s window (a correct code pasted twice logs in only once).
    step = twofa.verify_totp_step(secret, code, last_step=user.totp_last_step)
    if step is not None:
        # Burn this step so the same code cannot be replayed. Persisted by the
        # caller's commit (skipped on the RO standby).
        user.totp_last_step = step
        return 'totp'
    if code:
        consumed, new_store = twofa.consume_backup_code(user.backup_codes, code)
        if consumed:
            user.backup_codes = new_store
            db.session.commit()
            return 'backup_code'
    return ''


@bp.route('/login', methods=['GET', 'POST'])
# POST ONLY. Counting GETs rate-limited the *login page itself*: five renders a
# minute - a logout redirect, a couple of reloads, a failed attempt - and the
# user was locked out of the FORM, having guessed no password at all. Brute
# force is POST; the credential guard belongs on the verb that carries a
# credential. Per-account lockout below covers the distributed case.
@limiter.limit('5 per minute', methods=['POST'], exempt_when=_from_veyrs_scanner)
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))

    if request.method == 'GET':
        # A redirect here whose target is an app with its own sign-in (idle
        # lock, expired session on an app page): that app's page, not this
        # console form its people cannot use.
        from ..views.apps_portal import login_redirect_for
        portal = login_redirect_for(request.args.get('next'))
        if portal:
            return redirect(portal)

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        remember = request.form.get('remember') in ('1', 'on', 'true')

        user, refused = prove_password(username, password)
        if refused == 'locked':
            flash('Too many failed attempts — account temporarily locked. '
                  'Try again later.', 'danger')
            return render_template('auth/login.html')
        if refused == 'invalid':
            flash('Invalid username or password.', 'danger')
            return render_template('auth/login.html')
        if refused:
            flash(_inactive_message(user),
                  'warning' if user.is_pending_approval else 'danger')
            return render_template('auth/login.html')

        # 3) Second factor for local accounts that enabled it. The failure
        # counter is NOT cleared here: wrong codes count toward the same
        # lockout, and a correct password must not reset that count, or each
        # re-login would buy another nine code guesses.
        if user.is_local and user.totp_enabled:
            session['pending_2fa_user'] = user.id
            session['pending_2fa_remember'] = remember
            session['pending_2fa_next'] = _safe_next()
            session['pending_2fa_at'] = int(time.time())
            return redirect(url_for('auth.two_factor'))

        # Success clears any accumulated failure state.
        _clear_failures(user)
        _post_login(user, remember)
        return redirect(_safe_next())

    return render_template('auth/login.html')


@bp.route('/2fa', methods=['GET', 'POST'])
@limiter.limit('10 per minute')
def two_factor():
    uid = session.get('pending_2fa_user')
    if not uid:
        return redirect(url_for('auth.login'))
    started = session.get('pending_2fa_at')
    if (not isinstance(started, (int, float))
            or not 0 <= time.time() - started <= PENDING_2FA_TTL):
        _clear_pending_2fa()
        flash('The sign-in attempt expired. Please sign in again.', 'warning')
        return redirect(url_for('auth.login'))
    user = db.session.get(User, uid)
    if user is None or not user.is_active or not user.totp_enabled:
        _clear_pending_2fa()
        return redirect(url_for('auth.login'))
    now = datetime.utcnow()
    if user.locked_until and user.locked_until > now:
        _clear_pending_2fa()
        log_action('login.locked_attempt', target=user.username)
        flash('Too many failed attempts — account temporarily locked. '
              'Try again later.', 'danger')
        return redirect(url_for('auth.login'))

    if request.method == 'POST':
        code = (request.form.get('code', '') or '').strip()
        method = prove_code(user, code)
        used_backup = method == 'backup_code'
        if method:
            remember = bool(session.get('pending_2fa_remember', False))
            nxt = session.get('pending_2fa_next')
            _clear_pending_2fa()
            _clear_failures(user)
            _post_login(user, remember)
            log_action('login.2fa', target=user.username,
                       extra={'method': method})
            if used_backup:
                flash('Backup code accepted. '
                      f'{twofa.remaining_backup_codes(user.backup_codes)} backup code(s) left.',
                      'warning')
            return redirect(nxt if _is_safe_next(nxt) else url_for('index'))
        log_action('login.2fa_fail', target=user.username)
        if _record_failure(user, user.username, now):
            _clear_pending_2fa()
            flash('Too many failed attempts — account temporarily locked. '
                  'Try again later.', 'danger')
            return redirect(url_for('auth.login'))
        flash('Invalid authentication code.', 'danger')
        return redirect(url_for('auth.two_factor'))

    return render_template('auth/two_factor.html')


@bp.route('/logout')
@login_required
def logout():
    log_action('logout', target=current_user.username)
    logout_user()
    from ..services import app_signin as _app_signin
    _app_signin.forget_proofs()
    return redirect(url_for('auth.login'))


# ---------------------------------------------------------------------------
# Password recovery (local accounts only)
# ---------------------------------------------------------------------------
def _reset_link(token: str) -> str:
    """The absolute password-reset URL mailed to the account owner, on one of
    this node's own host names (``services/link_host.py``): an unauthenticated
    POST to /forgot with ``Host: attacker.example`` must not mail the victim a
    live reset token pointing at the attacker's server."""
    from ..services.link_host import external_url
    return external_url('auth.reset_password', token=token)


@bp.route('/forgot', methods=['GET', 'POST'])
@limiter.limit('5 per 15 minutes')
def forgot_password():
    if current_user.is_authenticated:
        return redirect(url_for('index'))

    sent_msg = ('If that account exists and has a recovery email on file, a '
                'password-reset link has been sent.')
    if request.method == 'POST':
        username = (request.form.get('username', '') or '').strip()
        user = User.query.filter_by(username=username).first()
        # Only local accounts with a recovery email can self-reset. Directory
        # accounts reset their password at the directory.
        if user and user.is_active and user.is_local and user.recovery_email:
            # Bind the token to the CURRENT password hash so the link dies the
            # moment it is used (the reset rotates the hash) — it is no longer
            # a reusable, hour-long bearer credential.
            token = twofa.make_reset_token(user.id, user.password_hash)
            link = _reset_link(token)
            body = (f"Hello {user.username},\n\n"
                    f"A password reset was requested for your SATOM account.\n"
                    f"Open this link to choose a new password (valid for 1 hour):\n\n"
                    f"{link}\n\n"
                    f"If you did not request this, you can ignore this email.\n")
            if email_service.is_configured():
                email_service.send_email(user.recovery_email,
                                         "SATOM — password reset", body)
            log_action('password_reset.request', target=user.username)
        else:
            # Don't reveal whether the account/recovery email exists.
            log_action('password_reset.request_unknown', target=username)
        flash(sent_msg, 'info')
        return redirect(url_for('auth.login'))

    return render_template('auth/forgot.html',
                           email_configured=email_service.is_configured())


@bp.route('/reset/<token>', methods=['GET', 'POST'])
@limiter.limit('10 per 15 minutes')
def reset_password(token):
    uid = twofa.read_reset_token(token)
    user = db.session.get(User, uid) if uid else None
    # reset_token_hash_ok rejects a token whose bound password hash no longer
    # matches — i.e. one that has already been spent (the reset changed the
    # hash) or one issued before a later password change. A stale link dies.
    if (user is None or not user.is_active or not user.is_local
            or not twofa.reset_token_hash_ok(token, user.password_hash)):
        flash('This password-reset link is invalid or has expired.', 'danger')
        return redirect(url_for('auth.login'))

    if request.method == 'POST':
        new_password = request.form.get('new_password', '')
        confirm = request.form.get('confirm_password', '')
        if password_problem(new_password):
            flash(password_problem(new_password), 'danger')
        elif new_password != confirm:
            flash('Passwords do not match.', 'danger')
        else:
            user.set_password(new_password)
            db.session.commit()
            log_action('password_reset.complete', target=user.username)
            flash('Your password has been reset. Please sign in.', 'success')
            return redirect(url_for('auth.login'))
        return render_template('auth/reset.html', token=token)

    return render_template('auth/reset.html', token=token)


# ---------------------------------------------------------------------------
# Profile
# ---------------------------------------------------------------------------
def _sign_ins(user_id: int) -> dict:
    """This session's sign-in and the one before it, read from the audit log.

    Every successful sign-in (local, 2FA, SSO, Apps portal) goes through
    ``_post_login``, which writes one ``login`` row carrying the client IP --
    so the newest row is THIS session and the next one is the previous visit.
    ``User`` keeps no IP of its own; a second copy would drift from the audit
    trail an operator checks when the account card looks wrong. A failing
    query renders the card without the line, never an error page.
    """
    from ..models import AuditLog
    try:
        rows = (AuditLog.query
                .filter_by(user_id=user_id, action='login')
                .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
                .limit(2).all())
    except Exception:  # noqa: BLE001 -- the profile must still render
        db.session.rollback()
        rows = []
    current = rows[0] if rows else None
    return {
        'current_ip': real_client_ip() or (current.ip_address if current else ''),
        'current_at': current.timestamp if current else None,
        'previous_ip': (rows[1].ip_address or '') if len(rows) > 1 else '',
        'previous_at': rows[1].timestamp if len(rows) > 1 else None,
    }


@bp.route('/profile')
@login_required
def profile():
    """Show the profile page. GET only: each card posts to its own small
    route. Security (2FA, recovery email) and Change Password live here since
    2026-10-23 -- they belong to this user, not to the installation -- but
    their POST routes stay in the settings blueprint, which sends each one
    back here (``#security`` / ``#password``)."""
    from ..services import cr_document, lang_policy, langs as lang_registry
    from ..services import bookmarks as bookmarks_svc
    from ..services import notification_guide, own_tokens
    is_admin = bool(current_user and current_user.can(Permission.USER_MANAGE))
    _pref = user_store.language(current_user.id)
    return render_template(
        'auth/profile.html',
        is_admin=is_admin,
        pref_lang=_pref,
        own_tab_choice=user_store.own_tab_choice(current_user.id),
        own_tab_default=user_store.own_tab_default(),
        bookmark_dims=bookmarks_svc.DIMENSIONS,
        bookmark_lens=bookmarks_svc.lens_for(current_user),
        bookmark_lens_title=bookmarks_svc.lens_title(
            bookmarks_svc.lens_for(current_user)),
        # What this INSTALL offers, not what the product speaks: an
        # administrator can withdraw a language in Settings, and a picker that
        # ignored that would keep offering a choice the chrome then refuses to
        # honour.
        lang_options=lang_policy.offered(),
        # A saved preference the install has since withdrawn. Reported instead
        # of quietly dropped: the option stays in the list, still selected, so
        # the user sees the answer they gave and learns why the page is not in
        # it -- and so pressing Save does not silently clear it.
        pref_withdrawn=bool(_pref and not lang_policy.is_offered(_pref)),
        pref_lang_label=(lang_registry.label(_pref) if _pref else ''),
        # Which languages a whole change document can actually be produced in.
        # Offered next to the picker rather than left implicit: a preference
        # the product cannot honour yet must SAY so on the page where it is
        # set, not fail to appear later on a form the operator is mid-way
        # through.
        doc_langs=[code for code, _label in cr_document.document_langs()],
        settings=store.general(),
        banner_templates=store.BANNER_TEMPLATES,
        banners=user_store.all_banners(current_user.id),
        banner_products=[(k, _BRAND_PRODUCTS[k]['name'])
                         for k in store.BANNER_PRODUCTS],
        twofa_status={
            'enabled': bool(getattr(current_user, 'totp_enabled', False)),
            'is_local': bool(getattr(current_user, 'is_local', True)),
            'recovery_email': getattr(current_user, 'recovery_email', '') or '',
            'remaining_codes': twofa.remaining_backup_codes(
                getattr(current_user, 'backup_codes', None)),
        },
        notify_categories=notification_guide.CATEGORIES,
        notify_muted=user_store.muted_categories(current_user.id),
        sign_ins=_sign_ins(current_user.id),
        # Set only by the enable / regenerate routes, which render this page
        # in their own response: the codes never travel in the cookie.
        backup_codes_once=g.pop('twofa_backup_codes_once', None),
        own_tokens=own_tokens.of(current_user),
        own_token_once=g.pop('own_token_once', None),
    )


@bp.route('/profile/language', methods=['POST'])
@login_required
def save_language():
    """Store (or clear) the signed-in user's language preference.

    A route of its own, like every preference on the profile page: a shared
    handler that also changed the password would demand a password to change a
    display preference -- or tempt the next editor to relax the password check
    for everyone.
    """
    from ..services import lang_policy

    submitted = (request.form.get('lang') or '').strip()
    # A language this install does not offer is refused rather than stored.
    # The picker already omits it, so reaching here means a stale form or a
    # replayed post -- and storing it would create exactly the state the gate
    # exists to prevent: a preference the chrome will never honour, with
    # nothing on the page saying why.
    if submitted and not lang_policy.is_offered(submitted):
        flash('That language is not offered on this installation.', 'warning')
        return redirect(url_for('auth.profile') + '#language')
    code = user_store.save_language(current_user.id, submitted)
    log_action('profile.language', target=(code or 'none'))
    flash('Language preference saved.' if code else
          'Language preference cleared \u2014 you will be asked each time.',
          'success')
    return redirect(url_for('auth.profile') + '#language')


@bp.route('/profile/own-tab', methods=['POST'])
@login_required
def save_own_tab():
    """Which browser tab Plugin Studio, Diagrams and Observability open in,
    for this user only. Blank = as the installation (Settings › Appearance)."""
    mode = user_store.save_own_tab_choice(current_user.id, request.form.get('own_tab'))
    log_action('profile.own_tab', target=mode or 'installation')
    flash('Saved. It applies from the next page you open.', 'success')
    return redirect(url_for('auth.profile') + '#own-tab')


@bp.route('/profile/calendar', methods=['POST'])
@login_required
def save_calendar_pref():
    """Switch the Calendar page and its nav entry on or off, for this user only.

    Separate route for the same reason as the language and bookmark forms: a
    shared handler that also changed the password would demand a password to
    hide a menu entry.

    AN UNCHECKED CHECKBOX SENDS NOTHING. The value is therefore read as
    "present == on", never as a string compared against 'on'/'1'/'true' -- a
    comparison would make the OFF direction unreachable from a real browser,
    which is the half of this switch the user actually asked for.

    THIS HIDES A VIEW. It does not disable anything: the changes on that grid
    are Change Requests and Scheduled Actions, and they keep being approved and
    keep firing on their windows whether or not this user draws them. The page
    and the flash both say so, because "disable the calendar" is a sentence an
    operator can reasonably read as "stop the scheduled work".
    """
    on = 'calendar_on' in request.form
    now = user_store.save_calendar_enabled(current_user.id, on)
    log_action('profile.calendar', target=('on' if now else 'off'))
    flash('Calendar switched on for your account.' if now else
          'Calendar hidden from your account. Scheduled changes and automations '
          'are unaffected \u2014 they still run on their windows.',
          'success')
    return redirect(url_for('auth.profile') + '#calendar')


@bp.route('/profile/notifications', methods=['POST'])
@login_required
def save_notification_prefs():
    """Switch bell categories (Configuration drift, Device health…) on or off,
    for this user only.

    One checkbox per category; PRESENT == on, as on the Calendar switch (an
    unchecked box sends nothing, so "off" is the absence). Muting stops new
    notices of that category being written for this user and marks the unread
    ones read so the bell stops counting them; nothing is deleted. It does not
    stop the finding: drift is still detected, audited and e-mailed by the
    alert rules in Settings, and every other user keeps receiving it.
    """
    from ..services import notification_guide
    from ..services import notifications as notify
    before = user_store.muted_categories(current_user.id)
    muted = [key for key, _label in notification_guide.CATEGORIES
             if ('on_' + key) not in request.form]
    now = user_store.save_muted_categories(current_user.id, muted)
    cleared = notify.mark_categories_read(
        current_user.id, [k for k in now if k not in before])
    log_action('profile.notifications', target=(','.join(now) or 'none'),
               extra={'muted': now, 'marked_read': cleared})
    if now:
        labels = ', '.join(notification_guide.category_label(k) for k in now)
        msg = ('Notifications saved. Muted for your account: %s. These findings '
               'are still detected and audited, and other users still receive '
               'them.' % labels)
        if cleared:
            msg += ' %d unread notice(s) of those categories marked read.' % cleared
        flash(msg, 'success')
    else:
        flash('Notifications saved. You receive every category.', 'success')
    return redirect(url_for('auth.profile') + '#notifications')


@bp.route('/profile/bookmark-view', methods=['POST'])
@login_required
def save_bookmark_view():
    """Store this user's bookmarks grouping order.

    Separate route for the same reason as the language form: a shared handler
    that also changed the password would either demand a password to re-order a
    sidebar or tempt the next editor to weaken the password check for everybody.

    The submitted order is validated by the service, never trusted: an
    unchecked value would leave :func:`services.bookmarks.lens_for` — which is
    deliberately forgiving, because it runs on every page — as the only thing
    between a typo and a tree the operator cannot explain.
    """
    from ..services import bookmarks as bookmarks_svc

    try:
        stack = bookmarks_svc.save_lens(current_user, request.form.getlist('dim'))
    except bookmarks_svc.BookmarkDenied as exc:
        # The reason reaches the operator. A bare "invalid" at 03:00 is what
        # sends people looking for a way around a rule instead of a way to
        # satisfy it.
        flash(str(exc), 'warning')
        return redirect(url_for('auth.profile') + '#bookmark-view')
    log_action('profile.bookmark_view', target=','.join(stack))
    flash('Bookmark grouping order saved.', 'success')
    return redirect(url_for('auth.profile') + '#bookmark-view')
