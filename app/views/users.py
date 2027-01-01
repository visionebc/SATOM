"""User management — create/edit users and assign permission PROFILES.

Authorization model: a user's capabilities come from their assigned ``Profile``
(``role`` is kept synced only for display/back-compat). Anti-lockout is
capability-based (``services.access``): the app never lets the number of ACTIVE
admin-capable users — those who can manage BOTH users and profiles — reach zero.
"""
from flask import Blueprint, render_template, request, flash, redirect, url_for, abort
from flask_login import login_required, current_user

from .. import permissions as perm
from ..auth.decorators import require_permission
from ..auth.password_policy import password_problem
from ..models import db, Permission, Profile, User
from ..services import access
from ..services import product_scope
from ..services.audit import log_action

bp = Blueprint('users', __name__, url_prefix='/users')

# Legacy roles still accepted on the create/edit forms for back-compat.
VALID_ROLES = {'readonly', 'operator', 'admin'}


def _get_user_model():
    return User


def _profiles_for_picker():
    return Profile.query.order_by(Profile.is_system.desc(), Profile.name).all()


def _system_profile(name: str) -> Profile | None:
    return Profile.query.filter_by(name=name, is_system=True).first()


def _assign_profile(user: User, profile: Profile) -> None:
    """Point a user at a profile and keep the legacy role column in sync.

    Assigns the RELATIONSHIP (not just the FK) so ``user.is_admin_capable``
    reflects the new profile immediately — the anti-lockout simulate depends on
    that being current before flush."""
    user.profile = profile
    user.role = profile.role_label


def _exceeds_actor(granted: set[str], adoms=frozenset()) -> bool:
    """True when ``granted`` (an effective permission set) holds anything the
    signed-in user does not. ``users.manage`` alone must never hand out more
    than its holder has — otherwise it is full admin one assignment away.

    ``adoms`` is the target's ADOM confinement (``None`` = every ADOM; the
    default empty set = "not part of this check"). A confined actor never
    reaches an account wider than itself: assigning an unconfined profile, or
    resetting the password of an unconfined user, would hand out every ADOM."""
    if not set(granted) <= current_user.effective_permissions:
        return True
    mine = product_scope.adoms_of(current_user)
    if mine is None:
        return False
    return adoms is None or not set(adoms) <= mine


def _is_last_admin(user: User) -> bool:
    """True when ``user`` is the only currently-enabled admin-capable user."""
    return (
        user.is_active
        and user.is_admin_capable
        and access.active_admin_count(exclude_id=user.id) == 0
    )


def _commit_unless_orphans_admins(action_label: str, target: str,
                                  extra: dict | None = None) -> bool:
    """Flush the pending change; commit if at least one admin-capable user
    remains, otherwise roll back. Returns True on commit. Writes the ONE audit
    row for the change (callers pass their details in ``extra``)."""
    db.session.flush()
    if access.active_admin_count() == 0:
        db.session.rollback()
        flash('Refused: that change would remove the last administrator '
              '(no remaining user could manage users AND profiles).', 'danger')
        return False
    db.session.commit()
    log_action(action_label, target=target, extra=extra)
    return True


@bp.route('/')
@login_required
def index():
    """The user list. Read-only for ``users.view``; every action on it stays
    behind ``users.manage`` (the buttons are hidden without it)."""
    if not (current_user.can('users.view') or current_user.can(Permission.USER_MANAGE)):
        abort(403)
    User = _get_user_model()
    users = User.query.order_by(User.username).all()
    from ..services import own_tokens
    return render_template('users/index.html', users=users,
                           api_sources=own_tokens.all_sources(),
                           profiles=_profiles_for_picker())


index.__required_permission__ = 'users.view'


@bp.route('/', methods=['POST'])
@login_required
@require_permission(Permission.USER_MANAGE)
def create():
    User = _get_user_model()
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    confirm = request.form.get('confirm_password', '')
    profile_id = (request.form.get('profile_id') or '').strip()
    role = request.form.get('role', 'readonly').strip()

    if not username or not password:
        flash('Username and password are required.', 'danger')
        return redirect(url_for('users.index'))
    if password_problem(password):
        flash(password_problem(password), 'danger')
        return redirect(url_for('users.index'))
    if confirm and confirm != password:
        flash('Passwords do not match.', 'danger')
        return redirect(url_for('users.index'))
    if User.query.filter_by(username=username).first():
        flash(f'Username {username} already exists.', 'danger')
        return redirect(url_for('users.index'))

    # Profile assignment takes precedence; fall back to the legacy role picker.
    profile = None
    if profile_id:
        profile = db.session.get(Profile, int(profile_id)) if profile_id.isdigit() else None
        if profile is None:
            flash('Selected profile no longer exists.', 'danger')
            return redirect(url_for('users.index'))
    else:
        if role not in VALID_ROLES:
            flash(f'Invalid role: {role}.', 'danger')
            return redirect(url_for('users.index'))
        profile = _system_profile(perm.role_to_profile_name(role))

    granted = (profile.effective if profile is not None else
               perm.expand(perm.SYSTEM_PROFILES.get(perm.role_to_profile_name(role), set())))
    if _exceeds_actor(granted, profile.adom_set if profile is not None else None):
        flash('Refused: you cannot grant permissions or ADOMs you do not hold yourself.', 'danger')
        return redirect(url_for('users.index'))

    user = User(username=username)
    if profile is not None:
        _assign_profile(user, profile)
    else:
        user.role = role  # extreme fallback (profiles not seeded) — keeps boot-safe
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    log_action('user.create', target=username,
               extra={'profile': profile.name if profile else None, 'role': user.role})
    flash(f'User {username} created.', 'success')
    return redirect(url_for('users.index'))


@bp.route('/<int:id>/profile', methods=['POST'])
@login_required
@require_permission(Permission.USER_MANAGE)
def set_profile(id):
    User = _get_user_model()
    user = User.query.get_or_404(id)
    profile_id = (request.form.get('profile_id') or '').strip()
    if not profile_id.isdigit():
        flash('No profile selected.', 'danger')
        return redirect(url_for('users.index'))
    profile = db.session.get(Profile, int(profile_id))
    if profile is None:
        flash('Selected profile no longer exists.', 'danger')
        return redirect(url_for('users.index'))
    # This also covers re-profiling oneself: only to a profile no wider than
    # the one already held (a self-downgrade stays possible, see anti-lockout).
    if _exceeds_actor(profile.effective, profile.adom_set):
        flash('Refused: you cannot assign a profile with permissions or ADOMs '
              'you do not hold yourself.', 'danger')
        return redirect(url_for('users.index'))

    old = user.profile.name if user.profile else user.role
    _assign_profile(user, profile)
    if not _commit_unless_orphans_admins('user.profile.set', user.username,
                                         extra={'from': old, 'to': profile.name}):
        return redirect(url_for('users.index'))
    flash(f'{user.username} is now on profile “{profile.name}”.', 'success')
    return redirect(url_for('users.index'))


@bp.route('/<int:id>/delete', methods=['POST'])
@login_required
@require_permission(Permission.USER_MANAGE)
def delete(id):
    User = _get_user_model()
    user = User.query.get_or_404(id)
    if _exceeds_actor(user.effective_permissions, user.allowed_adoms):
        flash(f'Refused: {user.username} holds permissions or ADOMs you do not; '
              'you cannot delete their account.', 'danger')
        return redirect(url_for('users.index'))
    if user.id == current_user.id:
        flash('You cannot delete your own account.', 'danger')
        return redirect(url_for('users.index'))
    if _is_last_admin(user):
        flash('Cannot delete the last remaining administrator.', 'danger')
        return redirect(url_for('users.index'))
    username = user.username
    db.session.delete(user)
    db.session.commit()
    log_action('user.delete', target=username)
    flash(f'User {username} deleted.', 'success')
    return redirect(url_for('users.index'))


@bp.route('/<int:id>/reset-password', methods=['POST'])
@login_required
@require_permission(Permission.USER_MANAGE)
def reset_password(id):
    User = _get_user_model()
    user = User.query.get_or_404(id)
    if _exceeds_actor(user.effective_permissions, user.allowed_adoms):
        flash(f'Refused: {user.username} holds permissions or ADOMs you do not; '
              'you cannot reset their password.', 'danger')
        return redirect(url_for('users.index'))
    if not user.is_local:
        flash(f'{user.username} signs in through the directory; its password '
              'is changed there, not in SATOM.', 'danger')
        return redirect(url_for('users.index'))
    new_password = request.form.get('new_password', '')
    if password_problem(new_password):
        flash(password_problem(new_password), 'danger')
        return redirect(url_for('users.index'))
    if new_password != request.form.get('confirm_password', new_password):
        flash('Passwords do not match.', 'danger')
        return redirect(url_for('users.index'))
    user.set_password(new_password)
    db.session.commit()
    log_action('user.reset_password', target=user.username)
    flash(f'Password for {user.username} reset successfully.', 'success')
    return redirect(url_for('users.index'))


@bp.route('/<int:id>/api-sources', methods=['POST'])
@login_required
@require_permission(Permission.USER_MANAGE)
def api_sources(id):
    """From which addresses the user's own API tokens are given and work."""
    from ..services import own_tokens
    user = _get_user_model().query.get_or_404(id)
    if _exceeds_actor(user.effective_permissions, user.allowed_adoms):
        flash(f'Refused: {user.username} holds permissions or ADOMs you do not; '
              'you cannot change their API addresses.', 'danger')
        return redirect(url_for('users.index'))
    try:
        nets = own_tokens.save_sources(user.id, request.form.get('sources', ''))
    except ValueError as exc:
        flash(str(exc), 'danger')
        return redirect(url_for('users.index'))
    log_action('user.api_sources', target=user.username, extra={'sources': nets})
    flash(f'API addresses of {user.username} saved.', 'success')
    return redirect(url_for('users.index'))


@bp.route('/<int:id>/clear-2fa', methods=['POST'])
@login_required
@require_permission(Permission.USER_MANAGE)
def clear_2fa(id):
    """Admin break-glass: clear a user's TOTP 2FA so they can sign in with just
    their password (e.g. lost authenticator). Local accounts only."""
    User = _get_user_model()
    user = User.query.get_or_404(id)
    if _exceeds_actor(user.effective_permissions, user.allowed_adoms):
        flash(f'Refused: {user.username} holds permissions or ADOMs you do not; '
              'you cannot clear their two-factor authentication.', 'danger')
        return redirect(url_for('users.index'))
    user.totp_enabled = False
    user.totp_secret = None
    user.backup_codes = None
    db.session.commit()
    log_action('user.clear_2fa', target=user.username)
    flash(f'Two-factor authentication cleared for {user.username}.', 'success')
    return redirect(url_for('users.index'))


@bp.route('/<int:id>/unlock', methods=['POST'])
@login_required
@require_permission(Permission.USER_MANAGE)
def unlock(id):
    """Clear a sign-in lockout (failed-attempt counter and lock expiry).

    Touches nothing else: a disabled or pending-approval account stays
    disabled -- enabling it is the separate Enable action."""
    User = _get_user_model()
    user = User.query.get_or_404(id)
    if _exceeds_actor(user.effective_permissions, user.allowed_adoms):
        flash(f'Refused: {user.username} holds permissions or ADOMs you do not; '
              'you cannot clear their lockout.', 'danger')
        return redirect(url_for('users.index'))
    was = {'failed_logins': user.failed_logins or 0,
           'locked_until': user.locked_until.isoformat() if user.locked_until else None}
    user.failed_logins = 0
    user.locked_until = None
    db.session.commit()
    log_action('user.unlock', target=user.username, extra=was)
    flash(f'Sign-in lockout cleared for {user.username}.', 'success')
    return redirect(url_for('users.index'))


@bp.route('/<int:id>/toggle-active', methods=['POST'])
@login_required
@require_permission(Permission.USER_MANAGE)
def toggle_active(id):
    User = _get_user_model()
    user = User.query.get_or_404(id)
    if _exceeds_actor(user.effective_permissions, user.allowed_adoms):
        flash(f'Refused: {user.username} holds permissions or ADOMs you do not; '
              'you cannot enable or disable their account.', 'danger')
        return redirect(url_for('users.index'))
    if user.id == current_user.id:
        flash('You cannot change your own account status.', 'danger')
        return redirect(url_for('users.index'))
    if user.is_active and _is_last_admin(user):
        flash('Cannot disable the last remaining administrator.', 'danger')
        return redirect(url_for('users.index'))
    extra = {}
    if user.is_pending_approval:
        # A new directory account carries the default profile, which sees every
        # device: approving it is choosing what it may do, never a plain Enable.
        pid = (request.form.get('profile_id') or '').strip()
        profile = db.session.get(Profile, int(pid)) if pid.isdigit() else None
        if profile is None:
            flash(f'Choose what {user.username} may do: Approve asks for a profile, '
                  'or for the services of an external person.', 'warning')
            return redirect(url_for('users.index'))
        if _exceeds_actor(profile.effective, profile.adom_set):
            flash('Refused: you cannot assign a profile with permissions or ADOMs '
                  'you do not hold yourself.', 'danger')
            return redirect(url_for('users.index'))
        _assign_profile(user, profile)
        extra = {'approved_with': profile.name}
    user.is_active = not user.is_active
    db.session.commit()
    state = 'enabled' if user.is_active else 'disabled'
    log_action('user.enabled.set', target=user.username, extra=dict(extra, state=state))
    flash(f'User {user.username} {state}.', 'success')
    return redirect(url_for('users.index'))


# --------------------------------------------------------------------------- #
#  SI-0038: the New user / Delete user wizards (Profiles, Groups and Users     #
#  pages). One step at a time in the browser; ONE request per wizard here, so  #
#  a refusal at the last step leaves nothing half made. Every guard is the one #
#  the single-step routes use: users.manage to make or delete a user,          #
#  profiles.manage for a new profile, never more than the actor holds, never   #
#  the last administrator.                                                     #
# --------------------------------------------------------------------------- #
from flask import jsonify  # noqa: E402


def _wizard_err(msg, code=400):
    db.session.rollback()
    return jsonify({'ok': False, 'error': msg}), code


@bp.route('/wizard/data')
@login_required
@require_permission(Permission.USER_MANAGE)
def wizard_data():
    from ..models_studio import UserGroup
    return jsonify({
        'profiles': [{'id': p.id, 'name': p.name, 'system': bool(p.is_system),
                      'apps_only': bool(p.is_apps_only)} for p in _profiles_for_picker()],
        'groups': [{'id': g.id, 'name': g.name} for g in UserGroup.query.order_by(UserGroup.name)],
        'users': [{'id': u.id, 'username': u.username,
                   'profile': u.profile.name if u.profile else u.role}
                  for u in User.query.order_by(User.username)],
        'can_profiles': bool(current_user.can('profiles.manage')),
    })


@bp.route('/wizard', methods=['POST'])
@login_required
@require_permission(Permission.USER_MANAGE)
def wizard_create():
    """``{profile: {id} | {new: {name, description, kind, base_id}},
    groups: {ids: [...], new: name}, user: {username, password, confirm}}``."""
    from ..models_studio import UserGroup
    from . import profiles as P
    body = request.get_json(silent=True) or {}
    pb, gb, ub = body.get('profile') or {}, body.get('groups') or {}, body.get('user') or {}
    username = (ub.get('username') or '').strip()
    password = ub.get('password') or ''
    if not username or not password:
        return _wizard_err('Username and password are required.')
    if password_problem(password):
        return _wizard_err(password_problem(password))
    if password != (ub.get('confirm') or ''):
        return _wizard_err('Passwords do not match.')
    if User.query.filter_by(username=username).first():
        return _wizard_err(f'Username {username} already exists.')

    newp = pb.get('new')
    if newp:
        if not current_user.can(P.MANAGE):
            return _wizard_err('Creating a profile needs the profiles.manage permission.', 403)
        name = (newp.get('name') or '').strip()
        if not name:
            return _wizard_err('The new profile needs a name.')
        if Profile.query.filter(db.func.lower(Profile.name) == name.lower()).first():
            return _wizard_err(f'A profile named “{name}” already exists.')
        base = db.session.get(Profile, int(newp['base_id'])) if str(newp.get('base_id') or '').isdigit() else None
        perms_ = set(base.permission_set) if base else set()
        adoms = base.adom_set if base else product_scope.adoms_of(current_user)
        if P._beyond_actor(perms_) or P._adoms_beyond_actor(adoms) or \
                (base and P._scope_beyond_actor(adoms, base.device_scope_map or {})):
            return _wizard_err('Refused: the permissions to copy reach beyond what you hold yourself.', 403)
        kind = newp.get('kind') if newp.get('kind') in Profile.KINDS else (base.kind if base else 'console')
        profile = Profile(name=name, description=(newp.get('description') or '').strip(),
                          is_system=False, kind=kind or 'console')
        profile.permission_set = perms_
        profile.adom_set = adoms
        if base:
            profile.device_scope = base.device_scope
        db.session.add(profile)
    else:
        pid = str(pb.get('id') or '')
        profile = db.session.get(Profile, int(pid)) if pid.isdigit() else None
        if profile is None:
            return _wizard_err('Choose a profile.')
    if _exceeds_actor(profile.effective, profile.adom_set):
        return _wizard_err('Refused: you cannot grant permissions or ADOMs you do not hold yourself.', 403)

    ids = {int(x) for x in gb.get('ids') or [] if str(x).isdigit()}
    groups = UserGroup.query.filter(UserGroup.id.in_(ids)).all() if ids else []
    if len(groups) != len(ids):
        return _wizard_err('A chosen group no longer exists.')
    gname = (gb.get('new') or '').strip()[:64]
    if gname:
        if UserGroup.query.filter(UserGroup.name == gname).first():
            return _wizard_err(f'A group named {gname} already exists.')
        g = UserGroup(name=gname, description='')
        db.session.add(g)
        groups.append(g)

    user = User(username=username)
    _assign_profile(user, profile)
    user.set_password(password)
    db.session.add(user)
    for g in groups:
        g.members.append(user)
    db.session.commit()
    if newp:
        log_action('profile.create', target=profile.name,
                   extra={'perms': sorted(profile.permission_set), 'kind': profile.kind,
                          'wizard': True})
    if gname:
        log_action('user_group.save', target=gname, extra={'members': [username], 'wizard': True})
    log_action('user.create', target=username,
               extra={'profile': profile.name, 'role': user.role,
                      'groups': [g.name for g in groups], 'wizard': True})
    return jsonify({'ok': True, 'user_id': user.id, 'profile_id': profile.id,
                    'profile_url': url_for('profiles.edit', id=profile.id) if newp else ''})


# --------------------------------------------------------------------------- #
#  A person from outside: Apps-only profile, one group and their services, in  #
#  one request (services.external_users).                                      #
# --------------------------------------------------------------------------- #
@bp.route('/external/data')
@login_required
@require_permission(Permission.USER_MANAGE)
def external_data():
    from ..services import external_users as EX
    people = [u for u in User.query.order_by(User.username)
              if u.id != current_user.id and not _is_last_admin(u)
              and not _exceeds_actor(u.effective_permissions, u.allowed_adoms)]
    people.sort(key=lambda u: not u.is_pending_approval)
    return jsonify({
        'profile': EX.PROFILE, 'group': EX.GROUP, 'services': EX.choices(),
        'users': [{'id': u.id, 'username': u.username, 'pending': u.is_pending_approval,
                   'profile': u.profile.name if u.profile else u.role} for u in people]})


@bp.route('/external', methods=['POST'])
@login_required
@require_permission(Permission.USER_MANAGE)
def external_save():
    """``{user_id} | {user: {username, password, confirm}}, services: [...], email``."""
    from ..services import external_users as EX
    from ..services.service_owners import OwnerError
    body = request.get_json(silent=True) or {}
    services = body.get('services')
    if not isinstance(services, list) or not services:
        return _wizard_err('Choose at least one service: without one the person sees nothing.')
    before = ''
    if body.get('user_id'):
        uid = str(body['user_id'])
        user = db.session.get(User, int(uid)) if uid.isdigit() else None
        if user is None:
            return _wizard_err('That user no longer exists.', 404)
        if user.id == current_user.id:
            return _wizard_err('You cannot make your own account external.', 409)
        if _exceeds_actor(user.effective_permissions, user.allowed_adoms):
            return _wizard_err(f'Refused: {user.username} holds permissions or ADOMs you do not.', 403)
        if _is_last_admin(user):
            return _wizard_err('That is the last remaining administrator.', 409)
        before = 'pending' if user.is_pending_approval else (user.profile.name if user.profile else user.role)
    else:
        ub = body.get('user') or {}
        username, password = (ub.get('username') or '').strip(), ub.get('password') or ''
        if not username or not password:
            return _wizard_err('Username and password are required.')
        if password_problem(password):
            return _wizard_err(password_problem(password))
        if password != (ub.get('confirm') or ''):
            return _wizard_err('Passwords do not match.')
        if User.query.filter_by(username=username).first():
            return _wizard_err(f'Username {username} already exists: choose it in the list instead.')
        user = User(username=username)
        user.set_password(password)
        db.session.add(user)
    try:
        with db.session.no_autoflush:
            res = EX.make_external(user, services, email=body.get('email') or '',
                                   by=current_user.username)
    except OwnerError as exc:
        return _wizard_err(str(exc))
    log_action('user.external', target=user.username, extra=dict(res, before=before or 'new'))
    return jsonify(dict(res, ok=True, username=user.username))


def _delete_plan(user):
    from ..models_api_token import ApiToken
    from ..models_studio import StudioAppGrant, UserGroup, user_group_members
    p = user.profile
    others = User.query.filter(User.profile_id == p.id, User.id != user.id).count() if p else 0
    blocked = ('You cannot delete your own account.' if user.id == current_user.id else
               f'Refused: {user.username} holds permissions or ADOMs you do not.'
               if _exceeds_actor(user.effective_permissions, user.allowed_adoms) else
               'Cannot delete the last remaining administrator.' if _is_last_admin(user) else '')
    groups = (UserGroup.query.join(user_group_members)
              .filter(user_group_members.c.user_id == user.id).order_by(UserGroup.name).all())
    return {'id': user.id, 'username': user.username, 'blocked': blocked,
            'profile': {'id': p.id, 'name': p.name, 'system': bool(p.is_system),
                        'others': others} if p else None,
            'profile_removable': bool(p and not p.is_system and others == 0
                                      and current_user.can('profiles.manage')),
            'groups': [g.name for g in groups],
            'tokens': ApiToken.query.filter_by(owner_user_id=user.id).count(),
            'app_grants': StudioAppGrant.query.filter_by(user_id=user.id).count()}


@bp.route('/<int:id>/delete-plan')
@login_required
@require_permission(Permission.USER_MANAGE)
def wizard_delete_plan(id):
    return jsonify(_delete_plan(db.session.get(User, id) or abort(404)))


@bp.route('/<int:id>/wizard-delete', methods=['POST'])
@login_required
@require_permission(Permission.USER_MANAGE)
def wizard_delete(id):
    """Delete the user (their API tokens, group memberships and app grants go
    with them, as with Delete on the list) and, when asked and nobody else
    uses it, their custom profile."""
    user = db.session.get(User, id) or abort(404)
    plan = _delete_plan(user)
    if plan['blocked']:
        return _wizard_err(plan['blocked'], 409)
    drop = bool((request.get_json(silent=True) or {}).get('delete_profile'))
    if drop and not plan['profile_removable']:
        return _wizard_err('That profile cannot be deleted with the user.', 409)
    profile = user.profile
    username, pname = user.username, (profile.name if profile else None)
    db.session.delete(user)
    if drop:
        db.session.delete(profile)
    db.session.flush()
    if access.active_admin_count() == 0:
        return _wizard_err('Refused: that would remove the last administrator.', 409)
    db.session.commit()
    log_action('user.delete', target=username,
               extra={'wizard': True, 'tokens': plan['tokens'], 'groups': plan['groups']})
    if drop:
        log_action('profile.delete', target=pname, extra={'wizard': True})
    return jsonify({'ok': True})
