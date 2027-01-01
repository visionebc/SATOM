"""One step for a person from outside: an Apps-only profile, one group, their services.

An external user holds no console permission at all. What they open are the apps
shared with the group :data:`GROUP`; what those apps show are the services
assigned to them (:mod:`service_owners`). Used by Users > External user and by
the approval of a directory account that signed in for the first time.
"""
from __future__ import annotations

from ..extensions import db
from ..models import AppId, AppIdPolicy, Profile
from ..models_studio import UserGroup
from . import service_owners as so

PROFILE = "external user"
GROUP = "External users"


def _profile(create: bool):
    rows = Profile.query.filter_by(kind="apps").order_by(Profile.id).all()
    # An Apps-only profile holds no console permission, whatever its name.
    p = next((r for r in rows if r.name.lower() == PROFILE), rows[0] if rows else None)
    if p is None and create:
        if Profile.query.filter(db.func.lower(Profile.name) == PROFILE).first():
            raise so.OwnerError("The profile “%s” is not Apps only. Rename it or change its type." % PROFILE)
        p = Profile(name=PROFILE, kind="apps", is_system=False,
                    description="People from outside: only the apps shared with them.")
        p.permission_set = set()
        db.session.add(p)
    return p


def _group(create: bool):
    g = UserGroup.query.filter(db.func.lower(UserGroup.name) == GROUP.lower()).first()
    if g is None and create:
        g = UserGroup(name=GROUP, description="People from outside: they see only their services.")
        db.session.add(g)
    return g


def choices() -> list:
    """``[{value, label}]``: the services and the AppIDs that can be assigned."""
    out = [{"value": "%d|%s" % (a.id, n), "label": "%s: %s" % (a.name, n)}
           for a in so.devices() for n in sorted(so.names_on(a), key=str.lower)]
    bound = dict(db.session.query(AppIdPolicy.app_id_id, db.func.count()).group_by(
        AppIdPolicy.app_id_id))
    return out + [{"value": "app|%d" % a.id, "label": "AppID %s (%d services)" % (
        a.app_id, bound.get(a.id, 0))} for a in AppId.query.filter_by(active=True).order_by(
            AppId.app_id) if bound.get(a.id)]


def _wanted(values) -> list:
    """The keyword arguments of :func:`service_owners.assign`, all checked."""
    devs, out = {str(a.id): a for a in so.devices()}, []
    for value in dict.fromkeys(str(v) for v in values):
        left, _sep, name = value.partition("|")
        if left == "app" and name.isdigit():
            a = db.session.get(AppId, int(name))
            if a is None or not a.active:
                raise so.OwnerError("An AppID of the list no longer exists.")
            out.append({"app_id": a})
        elif left in devs and name in so.names_on(devs[left]):
            out.append({"appliance": devs[left], "service": name})
        else:
            raise so.OwnerError(so.NOT_FOUND)
    return out


def make_external(user, values, *, email: str = "", by: str = "") -> dict:
    """Turn *user* (already in the session) into an external one and commit.

    Nothing is written when a service or the address is wrong. Groups the
    person already had stay: they are told in ``other_groups``."""
    wanted, email = _wanted(values), so.clean_email(email)
    user.profile = _profile(True)
    user.role = user.profile.role_label
    user.is_active = True
    group = _group(True)
    if user not in group.members:
        group.members.append(user)
    # flush: assign() commits row by row, and needs the ids
    db.session.flush()
    for w in wanted:
        so.assign(user=user, email=email, by=by, **w)
    db.session.commit()
    others = [g.name for g in UserGroup.query.filter(UserGroup.members.contains(user))
              if g.id != group.id]
    return {"profile": user.profile.name, "group": group.name, "other_groups": sorted(others),
            "services": [s.name for s in so.owned_services(user)], "apps": apps_of(user)}


def apps_of(user) -> list:
    """The names of the apps the person can open."""
    from . import studio_apps as SA
    return sorted(a["name"] for a in SA.portal_apps(user))
