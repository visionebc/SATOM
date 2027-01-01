"""Whose service is it: the one place that answers it.

A service is a FortiWeb server policy or a FortiADC virtual server. A person
owns it through

* an assignment (Administrator > Service owners) of that service, or of the
  AppID the service is bound to, to the person, to a SATOM group they are in,
  or to a directory group they were in at their last sign-in; or
* the AppID itself, when its catalog row has a column ``owner``, ``contact`` or
  ``group`` that holds exactly a SATOM user name or a SATOM group name.

RULES
-----
* No assignment = nothing. Never "everything".
* :func:`resolve` is the only way from a typed key to a service. It looks in
  the person's own list, so somebody else's service and one that does not exist
  get the same answer.
* The name must still be on the device (SATOM's copy). A renamed policy leaves
  the owner's list and shows up as "without owner": SATOM does not guess that
  it is the same service.
* The WAF team (``network.view``) also sees every service of the devices they
  may see.
"""
from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from datetime import datetime

from ..extensions import db
from ..models import AppId, AppIdPolicy, Appliance, User
from ..models_cache import DeviceObject
from ..models_service_owners import DirectoryMembership, ServiceOwner
from ..models_studio import DirectoryConnection, UserGroup

#: product -> the cached object type that is "a service"
LOGICAL = {"fortiweb": "server_policy", "fortiadc": "load_balance_virtual_server"}
NOT_FOUND = "There is no such service in your list."
APPID_COLUMNS = ("owner", "contact", "group")
CSV_COLUMNS = ("device", "service", "appid", "user", "group", "directory", "directory_group",
               "email")
MAX_CSV_ROWS = 5000


class OwnerError(ValueError):
    """Why nothing was saved, or :data:`NOT_FOUND`, in words for the page."""


@dataclass(frozen=True)
class Service:
    appliance: Appliance
    name: str
    #: how the person got it ("" = only as a member of the WAF team)
    via: str = ""

    @property
    def key(self) -> str:
        return "%d|%s" % (self.appliance.id, self.name)

    @property
    def mine(self) -> bool:
        return bool(self.via)


# -- what is on the devices ------------------------------------------------- #
def names_on(appliance) -> set:
    """The services of one device, from SATOM's copy."""
    logical = LOGICAL.get(appliance.kind or "fortiweb")
    if not logical:
        return set()
    q = db.session.query(DeviceObject.mkey).filter_by(
        appliance_id=appliance.id, logical_name=logical, depth=0)
    for layer in ("config", "deep"):
        names = {(r[0] or "").strip() for r in q.filter(DeviceObject.layer == layer)}
        if names:
            return names - {""}
    return set()


def devices() -> list:
    """Every device that can hold services and that the request's user sees."""
    from ..models import visible_appliances
    return (visible_appliances(Appliance.query.filter(Appliance.kind.in_(tuple(LOGICAL))))
            .order_by(Appliance.name).all())


# -- who the person is ------------------------------------------------------ #
def is_staff(user) -> bool:
    return bool(getattr(user, "is_active", False) and not getattr(user, "is_apps_only", True)
                and user.can("network.view"))


def _group_ids(user) -> set:
    from .studio_apps import group_ids_of
    return group_ids_of(user)


def _assignments(user) -> list:
    """The ``service_owner`` rows that name this person."""
    who = [ServiceOwner.user_id == user.id]
    groups = _group_ids(user)
    if groups:
        who.append(ServiceOwner.group_id.in_(groups))
    seen = {(m.connection_id, m.group_name)
            for m in DirectoryMembership.query.filter_by(user_id=user.id)}
    if seen and user.is_app_account:
        who.append(ServiceOwner.connection_id.in_({c for c, _g in seen}))
    return [r for r in ServiceOwner.query.filter(db.or_(*who))
            if r.connection_id is None
            or (r.connection_id == user.login_connection_id
                and (r.connection_id, r.directory_group.lower()) in seen)]


def _by_catalog(user) -> dict:
    """``{app_ids.id: column}`` where the AppID's own row names the person."""
    names = {n.lower() for (n,) in db.session.query(UserGroup.name).filter(
        UserGroup.id.in_(_group_ids(user) or [-1]))}
    out = {}
    for a in AppId.query.filter_by(active=True):
        cols = {str(k).strip().lower(): str(v).strip().lower() for k, v in a.extra_dict.items()}
        me = user.username.lower()
        if me in (cols.get("owner"), cols.get("contact")):
            out[a.id] = "owner" if cols.get("owner") == me else "contact"
        elif cols.get("group") and cols["group"] in names:
            out[a.id] = "group"
    return out


def owned_services(user) -> list:
    """What this person owns, and nothing else, ordered by device and name."""
    if user is None or not getattr(user, "id", None) or not user.is_active:
        return []
    return _on_devices(_assignments(user), _by_catalog(user))


def _on_devices(rows, app_ids: dict) -> list:
    """The services of assignment *rows* and of *app_ids* ``{id: how}`` that
    are still on their device, ordered by device and name."""
    direct = {}
    for r in rows:
        if r.app_id_id is not None:
            app_ids[r.app_id_id] = "assigned"
        elif r.appliance_id is not None:
            direct[(r.appliance_id, r.service)] = "assignment"
    if app_ids:
        bound = (db.session.query(AppIdPolicy, AppId).join(AppId, AppId.id == AppIdPolicy.app_id_id)
                 .filter(AppId.id.in_(app_ids), AppId.active.is_(True)))
        for b, a in bound:
            direct.setdefault((b.appliance_id, b.server_policy), "AppID %s" % a.app_id)
    out, here = [], {}
    devs = {a.id: a for a in Appliance.query.filter(
        Appliance.id.in_({aid for aid, _n in direct} or [-1]),
        Appliance.kind.in_(tuple(LOGICAL)))}
    for (aid, name), via in direct.items():
        ap = devs.get(aid)
        if ap is None:
            continue
        if aid not in here:
            here[aid] = names_on(ap)
        if name in here[aid]:
            out.append(Service(ap, name, via))
    return sorted(out, key=lambda s: (s.appliance.name.lower(), s.name.lower()))


def group_services(group_id: int) -> list:
    """The services assigned to one SATOM group, whoever is in it."""
    return _on_devices(ServiceOwner.query.filter_by(group_id=group_id).all(), {})


def services_for(user) -> list:
    """The person's services first; for the WAF team also every other service
    of the devices they may see in this ADOM."""
    mine = owned_services(user)
    if not is_staff(user):
        return mine
    have = {s.key for s in mine}
    rest = [Service(ap, n) for ap in devices() for n in sorted(names_on(ap), key=str.lower)]
    return mine + [s for s in rest if s.key not in have]


def resolve(user, key) -> Service:
    """The service *key* (``<device id>|<name>``) FROM THE PERSON'S LIST."""
    aid, _sep, name = str(key or "").partition("|")
    if aid.isdigit() and name:
        for s in owned_services(user):
            if s.appliance.id == int(aid) and s.name == name:
                return s
        if is_staff(user):
            ap = next((a for a in devices() if a.id == int(aid)), None)
            if ap is not None and name in names_on(ap):
                return Service(ap, name)
    raise OwnerError(NOT_FOUND)


# -- who owns a service ------------------------------------------------------ #
def owners_of(appliance_id: int, name: str) -> list:
    """The assignment rows that cover one service."""
    bound = AppIdPolicy.query.filter_by(appliance_id=appliance_id, server_policy=name).first()
    cond = db.and_(ServiceOwner.appliance_id == appliance_id, ServiceOwner.service == name)
    if bound is not None and bound.app and bound.app.active:
        cond = db.or_(cond, ServiceOwner.app_id_id == bound.app_id_id)
    return ServiceOwner.query.filter(cond).order_by(ServiceOwner.id).all()


def owner_emails(appliance_id: int, name: str) -> list:
    return sorted({o.email for o in owners_of(appliance_id, name) if o.email})


def without_owner(appliances) -> list:
    """``[(appliance, name)]`` of the services nobody would see."""
    direct = {(r.appliance_id, r.service) for r in ServiceOwner.query.filter(
        ServiceOwner.appliance_id.isnot(None))}
    owned_apps = {r.app_id_id for r in ServiceOwner.query.filter(
        ServiceOwner.app_id_id.isnot(None))}
    people = {u.lower() for (u,) in db.session.query(User.username)}
    groups = {g.lower() for (g,) in db.session.query(UserGroup.name)}
    for a in AppId.query.filter_by(active=True):
        cols = {str(k).strip().lower(): str(v).strip().lower() for k, v in a.extra_dict.items()}
        if cols.get("owner") in people or cols.get("contact") in people \
                or cols.get("group") in groups:
            owned_apps.add(a.id)
    active = {i for (i,) in db.session.query(AppId.id).filter(AppId.active.is_(True))}
    direct |= {(b.appliance_id, b.server_policy) for b in AppIdPolicy.query
               if b.app_id_id in owned_apps & active}
    return [(ap, n) for ap in appliances for n in sorted(names_on(ap), key=str.lower)
            if (ap.id, n) not in direct]


def label(row: ServiceOwner) -> str:
    """Who, in words."""
    if row.user_id:
        u = db.session.get(User, row.user_id)
        return u.username if u else "?"
    if row.group_id:
        g = db.session.get(UserGroup, row.group_id)
        return g.name if g else "?"
    c = db.session.get(DirectoryConnection, row.connection_id) if row.connection_id else None
    return "%s (%s)" % (row.directory_group, c.name if c else "?")


# -- assign ------------------------------------------------------------------ #
def clean_email(email) -> str:
    email = str(email or "").strip()[:255]
    if email and ("@" not in email or any(c in email for c in " ,;\r\n<>")):
        raise OwnerError("%s is not one e-mail address." % email[:80])
    return email


def assign(*, appliance=None, service: str = "", app_id: AppId | None = None, user=None,
           group=None, connection=None, directory_group: str = "", email: str = "",
           by: str = "") -> tuple:
    """``(row, created)``. The same assignment twice only updates the address."""
    service, directory_group = (service or "").strip(), (directory_group or "").strip()[:512]
    email = clean_email(email)
    if (app_id is None) == (appliance is None):
        raise OwnerError("Choose a service or an AppID, not both.")
    if appliance is not None and service not in names_on(appliance):
        raise OwnerError("%s has no service called %s in SATOM's copy." % (
            appliance.name, service or "(empty)"))
    if sum(x is not None for x in (user, group, connection)) != 1:
        raise OwnerError("Choose one owner: a person, a SATOM group or a directory group.")
    if connection is not None and not directory_group:
        raise OwnerError("Write the directory group.")
    what = {"appliance_id": appliance.id if appliance else None,
            "service": service if appliance else "", "app_id_id": app_id.id if app_id else None,
            "user_id": user.id if user else None, "group_id": group.id if group else None,
            "connection_id": connection.id if connection else None}
    row = next((r for r in ServiceOwner.query.filter_by(**what)
                if r.directory_group.lower() == (directory_group.lower() if connection else "")),
               None)
    created = row is None
    if created:
        row = ServiceOwner(created_by=(by or "")[:64],
                           directory_group=directory_group if connection else "", **what)
        db.session.add(row)
    if created or email:
        row.email = email
    db.session.commit()
    return row, created


def remove(row: ServiceOwner) -> None:
    db.session.delete(row)
    db.session.commit()


def import_csv(text: str, *, appliances, by: str = "") -> dict:
    """Columns: :data:`CSV_COLUMNS`, in any order, with a header line. Every
    good line is saved, every bad one is reported with its number."""
    out = {"created": 0, "same": 0, "errors": []}
    text = (text or "").lstrip("\ufeff")
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    rows = csv.reader(io.StringIO(text), dialect)
    head = [h.strip().lower().replace(" ", "_") for h in next(rows, [])]
    if "service" not in head and "appid" not in head:
        raise OwnerError("The first line must name the columns: %s." % ", ".join(CSV_COLUMNS))
    devs = {a.name.lower(): a for a in appliances}
    for n, cells in enumerate(rows, start=2):
        if n > MAX_CSV_ROWS + 1:
            out["errors"].append("Only the first %d lines were read." % MAX_CSV_ROWS)
            break
        r = {h: (cells[i].strip() if i < len(cells) else "") for i, h in enumerate(head)}
        if not any(r.values()):
            continue
        try:
            _row, created = assign(by=by, email=r.get("email", ""), **_named(r, devs))
        except OwnerError as exc:
            out["errors"].append("Line %d: %s" % (n, exc))
            continue
        out["created" if created else "same"] += 1
    return out


def _named(r: dict, devs: dict) -> dict:
    """The objects one CSV line names, or OwnerError."""
    def find(value, model, column, what):
        if not value:
            return None
        got = model.query.filter(db.func.lower(column) == value.lower()).first()
        if got is None:
            raise OwnerError("There is no %s called %s." % (what, value))
        return got
    ap = devs.get(r.get("device", "").lower())
    if r.get("device") and ap is None:
        raise OwnerError("There is no device called %s." % r["device"])
    if r.get("service") and ap is None:
        raise OwnerError("The device is missing.")
    return {"appliance": ap, "service": r.get("service", ""),
            "app_id": find(r.get("appid"), AppId, AppId.app_id, "AppID"),
            "user": find(r.get("user"), User, User.username, "user"),
            "group": find(r.get("group"), UserGroup, UserGroup.name, "SATOM group"),
            "connection": find(r.get("directory"), DirectoryConnection, DirectoryConnection.slug,
                               "sign-in directory"),
            "directory_group": r.get("directory_group", "")}


# -- directory groups -------------------------------------------------------- #
def assigned_groups(connection_id: int) -> list:
    return sorted({g for (g,) in db.session.query(ServiceOwner.directory_group).filter(
        ServiceOwner.connection_id == connection_id) if g})


def remember_groups(user, conn, member) -> None:
    """At a sign-in through *conn*: keep which ASSIGNED groups the person is in.
    ``member(names)`` returns those of *names* the directory confirms. The rows
    are replaced, so leaving a group ends the access at the next sign-in; a
    directory that cannot be asked confirms nothing."""
    names = assigned_groups(conn.id)
    try:
        found = {str(g).lower() for g in member(names)} if names else set()
    except Exception:  # noqa: BLE001 -- fail closed, never block the sign-in
        found = set()
    try:
        DirectoryMembership.query.filter_by(user_id=user.id, connection_id=conn.id).delete()
        for g in sorted(found & {n.lower() for n in names}):
            db.session.add(DirectoryMembership(user_id=user.id, connection_id=conn.id,
                                               group_name=g, seen_at=datetime.utcnow()))
        db.session.commit()
    except Exception:  # noqa: BLE001 -- read-only standby: the stored groups stand
        db.session.rollback()
