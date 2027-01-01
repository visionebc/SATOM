"""SQLAlchemy ORM models."""
from __future__ import annotations

import enum
import json
import re
from datetime import datetime
from typing import Any

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from . import permissions as _perm
from .extensions import db


# ---------------------------------------------------------------------------
# RBAC primitives
# ---------------------------------------------------------------------------

class Role(enum.Enum):
    readonly = "readonly"
    operator = "operator"
    admin = "admin"


class Permission:
    VIEW = "view"
    BACKUP = "backup"
    CONFIG_WRITE = "config_write"
    REGISTRY_EDIT = "registry_edit"
    USER_MANAGE = "user_manage"


ROLE_PERMISSIONS: dict[str, set[str]] = {
    Role.readonly.value: {Permission.VIEW},
    Role.operator.value: {Permission.VIEW, Permission.BACKUP, Permission.CONFIG_WRITE},
    Role.admin.value: {
        Permission.VIEW,
        Permission.BACKUP,
        Permission.CONFIG_WRITE,
        Permission.REGISTRY_EDIT,
        Permission.USER_MANAGE,
    },
}


# ---------------------------------------------------------------------------
# User
# ---------------------------------------------------------------------------

class User(db.Model, UserMixin):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    # ``role`` is retained for back-compat and display (badges/counters). The
    # authoritative permission source is ``profile`` when one is assigned.
    role = db.Column(db.String(16), nullable=False, default=Role.readonly.value)
    profile_id = db.Column(
        db.Integer, db.ForeignKey("profiles.id", ondelete="SET NULL"),
        nullable=True, index=True,
    )
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    last_login = db.Column(db.DateTime, nullable=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False)

    # External authentication + local 2FA (added 2026-06-30)
    auth_source = db.Column(db.String(16), nullable=False, default="local")
    totp_secret = db.Column(db.String(512), nullable=True)
    totp_enabled = db.Column(db.Boolean, nullable=False, default=False)
    recovery_email = db.Column(db.String(256), nullable=True)
    backup_codes = db.Column(db.Text, nullable=True)
    # Highest TOTP timestep already accepted for this account. A code is only
    # honoured when its step is strictly newer, so one cannot be replayed
    # inside its validity window. NULL = no 2FA login has happened yet.
    totp_last_step = db.Column(db.Integer, nullable=True)

    # Per-account brute-force lockout (the IP rate-limit alone can't isolate a
    # targeted account when attempts arrive from many clients).
    failed_logins = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)

    # An account made by an app's sign-in (services.app_signin) is pinned to
    # the directory connection that proved it -- ``auth_source == "app"`` and
    # the username qualified ``<name>@<connection slug>``. No FK on purpose:
    # the connection table lives in models_studio, and deleting a connection
    # that still owns accounts is refused by services.directory_connections.
    login_connection_id = db.Column(db.Integer, nullable=True, index=True)

    # audit relationship (back-ref from AuditLog)
    audit_logs = db.relationship("AuditLog", backref="user", lazy="dynamic")
    profile = db.relationship("Profile", lazy="joined", foreign_keys=[profile_id])

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password, method="scrypt")
        if self.id is not None:     # a new password ends the tokens the old one opened
            from .services import own_tokens
            own_tokens.end_all(self.id)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    @property
    def is_local(self) -> bool:
        """True for accounts that authenticate against the local DB."""
        return (self.auth_source or "local") == "local"

    @property
    def is_external(self) -> bool:
        """True for directory (AD/LDAP/RADIUS) accounts."""
        return not self.is_local

    @property
    def is_app_account(self) -> bool:
        """True for an account an app's sign-in created: it authenticates only
        against its own directory connection, never through /auth/login."""
        return (self.auth_source or "local") == "app"

    @property
    def is_apps_only(self) -> bool:
        """True when the assigned profile is Apps only (services.apps_only).
        An app account without a profile is confined too: it was never meant
        to have the console."""
        if self.profile is not None:
            return self.profile.is_apps_only
        return self.is_app_account

    @property
    def is_pending_approval(self) -> bool:
        """A directory account that is disabled and has NEVER signed in.

        That is the exact shape the import / approval gate produces, and it is
        distinguishable from an admin-disabled account, which by definition has
        a ``last_login`` (an account nobody ever used could not have been
        "revoked"). The distinction matters at the login screen: pending is a
        WAITING state, disabled is a REFUSAL, and telling a user the wrong one
        sends them to the wrong person for help."""
        return self.is_external and not self.is_active and self.last_login is None

    @property
    def effective_permissions(self) -> set[str]:
        """The authoritative permission set for this user.

        Profile assigned  -> the profile's granular keys plus the legacy coarse
                             keys they imply (so old gates keep working).
        No profile        -> fall back to the legacy ``role`` table, expanded
                             with the granular keys those coarse keys imply.
        """
        if self.profile is not None:
            return self.profile.effective
        if self.is_app_account:
            return set()
        # No profile (un-migrated / freshly built object): treat the legacy
        # role as its equivalent system profile so both granular and coarse
        # gates resolve exactly like a migrated user would.
        gran = _perm.SYSTEM_PROFILES.get(_perm.role_to_profile_name(self.role), set())
        return _perm.expand(gran)

    def can(self, permission: str) -> bool:
        return permission in self.effective_permissions

    @property
    def allowed_adoms(self) -> frozenset[str] | None:
        """The product ADOM keys this user is confined to, or ``None`` for
        every ADOM. Comes from the assigned profile; a user without one (legacy
        role) is unrestricted, exactly like the role it falls back to."""
        if self.profile is not None:
            return self.profile.adom_set
        return None

    @property
    def device_scope(self) -> dict | None:
        """The device scope of the assigned profile (``Profile.device_scope_map``);
        ``None`` for a user without one, like :attr:`allowed_adoms`."""
        if self.profile is not None:
            return self.profile.device_scope_map
        return None

    @property
    def permissions(self) -> set[str]:
        return self.effective_permissions

    @property
    def is_admin_capable(self) -> bool:
        """True if this user can administer access itself (manage users AND
        profiles). Drives the capability-based anti-lockout guard."""
        return _perm.ADMIN_CAPABILITIES <= self.effective_permissions

    def __repr__(self) -> str:
        return f"<User {self.username!r} role={self.role!r} profile_id={self.profile_id}>"


# ---------------------------------------------------------------------------
# Profile — admin-definable permission profile (granular keys)
# ---------------------------------------------------------------------------

class Profile(db.Model):
    """A named set of granular permission keys an admin composes once and
    assigns to users. The three seeded ``is_system`` profiles (readonly /
    operator / admin) reproduce the legacy 3-role behavior and cannot be
    renamed or deleted; custom profiles are fully editable."""

    __tablename__ = "profiles"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), unique=True, nullable=False, index=True)
    description = db.Column(db.Text, nullable=True, default="")
    permissions = db.Column(db.Text, nullable=False, default="[]")  # JSON list of keys
    # ADOM confinement (2026-10-15): JSON list of product ADOM keys. '' / [] =
    # every ADOM. Read through ``adom_set`` and enforced by
    # services.product_scope — never compare this column directly.
    adoms = db.Column(db.Text, nullable=False, default="")
    is_system = db.Column(db.Boolean, nullable=False, default=False)
    # Device scope (2026-11-07): WHERE inside its ADOMs. JSON
    # ``{adom: {entry: null | [partition, ...]}}`` -- an entry is a chassis
    # (services.device_scope.entry_key) or, in an ADOM of servers, a server;
    # null = every partition (also the ones found later), a list = only those.
    # An ADOM absent from the map keeps all its devices; '' = no scope at all.
    # Read through ``device_scope_map`` and enforced by services.product_scope
    # -- it only ever NARROWS what the ADOMs give, never widens it.
    device_scope = db.Column(db.Text, nullable=False, default="", server_default="")
    #: ``console`` (the permission matrix decides) or ``apps`` (Apps only: the
    #: account reaches the Plugin Studio apps it is given and nothing else --
    #: services.apps_only). 2026-10-30.
    kind = db.Column(db.String(16), nullable=False, default="console",
                     server_default="console")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(
        db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False
    )

    KINDS = ("console", "apps")

    @property
    def is_apps_only(self) -> bool:
        """Anything but ``console`` confines: an unknown or corrupted kind must
        not widen access, so it reads as the narrower one."""
        return (self.kind or "console") != "console"

    @property
    def permission_set(self) -> set[str]:
        if self.is_apps_only:
            # An Apps-only profile holds no permission, whatever the column
            # says: the matrix is not how it grants anything.
            return set()
        try:
            raw = json.loads(self.permissions or "[]")
        except (ValueError, TypeError):
            return set()
        if not isinstance(raw, list):
            return set()
        # Only keep keys that exist in the current catalog — drops stale/bogus.
        return {k for k in raw if _perm.is_valid_key(k)}

    @permission_set.setter
    def permission_set(self, value) -> None:
        clean = sorted({k for k in (value or set()) if _perm.is_valid_key(k)})
        self.permissions = json.dumps([] if self.is_apps_only else clean)

    def has(self, key: str) -> bool:
        return key in self.permission_set

    @property
    def adom_set(self) -> frozenset[str] | None:
        """ADOM keys this profile is confined to; ``None`` = every ADOM.

        A value that cannot be parsed confines to NOTHING (empty set) rather
        than to everything: a corrupted restriction must not widen access."""
        raw = (self.adoms or "").strip()
        if not raw:
            return None
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            return frozenset()
        if not isinstance(data, list):
            return frozenset()
        keys = {str(k).strip().lower() for k in data if isinstance(k, str)}
        keys.discard("")
        keys.discard("global")
        return frozenset(keys) if keys else None

    @adom_set.setter
    def adom_set(self, value) -> None:
        keys = sorted({str(k).strip().lower() for k in (value or ())
                       if str(k).strip() and str(k).strip().lower() != "global"})
        self.adoms = json.dumps(keys) if keys else ""

    #: What an unreadable device scope reads as: every ADOM confined to NO
    #: device. A corrupted restriction must not widen access.
    DEVICE_SCOPE_DENY = {"*": {}}

    @property
    def device_scope_map(self) -> dict | None:
        """``{adom: {entry: frozenset(partitions) | None}}``; ``None`` = no
        device scope (every device of the profile's ADOMs).

        Fails closed like :attr:`adom_set`: anything that cannot be read is
        :data:`DEVICE_SCOPE_DENY` (no device anywhere), never "everything"."""
        raw = (self.device_scope or "").strip()
        if not raw:
            return None
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            return dict(self.DEVICE_SCOPE_DENY)
        if not isinstance(data, dict):
            return dict(self.DEVICE_SCOPE_DENY)
        out = {}
        for adom, entries in data.items():
            if not isinstance(adom, str) or not adom.strip() or not isinstance(entries, dict):
                return dict(self.DEVICE_SCOPE_DENY)
            ent = {}
            for key, parts in entries.items():
                if not isinstance(key, str) or not key.strip():
                    return dict(self.DEVICE_SCOPE_DENY)
                if parts is None:
                    ent[key.strip()] = None
                elif isinstance(parts, list) and all(isinstance(x, str) for x in parts):
                    ent[key.strip()] = frozenset(x.strip().lower() for x in parts)
                else:
                    return dict(self.DEVICE_SCOPE_DENY)
            out[adom.strip().lower()] = ent
        return out or None

    @device_scope_map.setter
    def device_scope_map(self, value) -> None:
        clean = {}
        for adom, entries in (value or {}).items():
            a = str(adom or "").strip().lower()
            if not a or a == "global" or not entries:
                continue
            clean[a] = {str(k).strip(): (None if parts is None
                                         else sorted({str(x).strip().lower()
                                                      for x in parts if str(x).strip()}))
                        for k, parts in entries.items() if str(k).strip()}
            clean[a] = {k: v for k, v in clean[a].items() if v is None or v}
            if not clean[a]:
                del clean[a]
        self.device_scope = json.dumps(clean, sort_keys=True) if clean else ""

    @property
    def effective(self) -> set[str]:
        """Granular keys plus the legacy coarse keys they imply."""
        return _perm.expand(self.permission_set)

    @property
    def derived_coarse(self) -> set[str]:
        return _perm.derive_coarse(self.permission_set)

    @property
    def is_admin_capable(self) -> bool:
        return _perm.ADMIN_CAPABILITIES <= self.effective

    @property
    def role_label(self) -> str:
        """Best-effort legacy role string for display."""
        return _perm.coarse_for_role_label(self.effective)

    def __repr__(self) -> str:
        return f"<Profile {self.name!r} system={self.is_system} perms={len(self.permission_set)}>"


# ---------------------------------------------------------------------------
# Appliance
# ---------------------------------------------------------------------------

def _fernet():
    """Lazy-load Fernet to avoid import-time env dependency.

    Same key policy as every other encrypted column (one place:
    app.config.enforce_fernet_key via services.encryption)."""
    from app.services.encryption import _get_fernet
    return _get_fernet()


def _parse_tags(raw):
    """Tolerant tags parser: accepts JSON array, comma string, or empty."""
    if not raw:
        return []
    raw = raw.strip()
    if raw.startswith('['):
        try:
            return json.loads(raw)
        except (ValueError, TypeError):
            pass
    return [t.strip() for t in raw.split(',') if t.strip()]


_TLS_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_TLS_NAME_RE = re.compile(r"%s(?:\.%s)*\.?" % (_TLS_LABEL, _TLS_LABEL))


def clean_tls_name(raw):
    """``(name or None, error or None)`` for a posted TLS certificate name.

    A DNS name or an IP address; empty clears it. No wildcard: the name is
    what the certificate is checked AGAINST, so it is a concrete host name
    the certificate covers (``*.corp`` in the certificate covers
    ``fwb.corp`` here)."""
    import ipaddress
    name = (raw or "").strip()
    if not name:
        return None, None
    if len(name) > 253:
        return None, "the TLS certificate name is longer than 253 characters"
    try:
        ipaddress.ip_address(name)
        return name, None
    except ValueError:
        pass
    if not _TLS_NAME_RE.fullmatch(name):
        return None, ("the TLS certificate name must be a host name the "
                      "certificate carries (e.g. fwb-cluster.example.com) or "
                      "an IP address — no wildcard, no scheme, no port")
    return name.rstrip("."), None


class Appliance(db.Model):
    __tablename__ = "appliances"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(128), unique=True, nullable=False, index=True)
    kind = db.Column(db.String(32), nullable=False, default="fortiweb")  # 'fortiweb'|'fortiadc'
    host = db.Column(db.String(253), nullable=False)
    port = db.Column(db.Integer, nullable=False, default=443)
    username = db.Column(db.String(64), nullable=False)
    password_enc = db.Column(db.Text, nullable=False)  # Fernet-encrypted
    # The row's OWN TLS setting. Clients read ``verify_ssl`` (a property,
    # below), which for a cluster member is its cluster's setting (SA-0012).
    own_verify_ssl = db.Column("verify_ssl", db.Boolean, nullable=False, default=True)
    # The name the appliance's certificate is checked against when it is not
    # the address SATOM connects to (SA-0015): an HA pair presents ONE synced
    # certificate, which names the cluster, not each member's IP. Empty = the
    # host. Clients read ``tls_name`` (members follow their cluster).
    own_tls_server_name = db.Column("tls_server_name", db.String(253), nullable=True)
    vdom = db.Column(db.String(64), nullable=True)
    tags = db.Column(db.Text, nullable=True)           # JSON list of strings
    department = db.Column(db.String(128), nullable=True)
    zone = db.Column(db.String(128), nullable=True)
    line = db.Column(db.String(128), nullable=True)
    ssh_port = db.Column(db.Integer, nullable=True, default=22)
    # The CLI login, when it is NOT the API credential. FortiAuthenticator's
    # REST takes an API key that its SSH refuses (fac01, 2026-10-09), so one
    # secret per row cannot serve both. NULL = SSH uses ``password``.
    ssh_password_enc = db.Column(db.Text, nullable=True)  # Fernet-encrypted
    # The CLI USER, when it is not ``username``. A FortiGate registered with a
    # REST api-user (fgt02's ``lab-satom-rw``, 2026-10-14) cannot open SSH with
    # it at all. NULL = SSH logs in as ``username``.
    ssh_username = db.Column(db.String(64), nullable=True)
    # SNMP v2c polling (services/snmp_collect): opt-in per appliance. The
    # community string is a credential and is kept like the passwords above —
    # Fernet column, mirrored to the vault when one is configured.
    snmp_enabled = db.Column(db.Boolean, nullable=False, default=False)
    snmp_port = db.Column(db.Integer, nullable=True)                 # default 161
    snmp_community_enc = db.Column(db.Text, nullable=True)           # Fernet-encrypted
    # Scheduled configuration backup to the backup server
    # (services/device_backup_sched): kept on the row that owns the device.
    server_backup_enabled = db.Column(db.Boolean, nullable=False, default=False)
    server_backup_hours = db.Column(db.Integer, nullable=True)       # default 24
    server_backup_time = db.Column(db.String(5), nullable=True)      # "02:00", whole-day intervals
    server_backup_keep = db.Column(db.Integer, nullable=True)        # default 14
    server_backup_tried_at = db.Column(db.DateTime, nullable=True)
    server_backup_ok_at = db.Column(db.DateTime, nullable=True)
    server_backup_error = db.Column(db.Text, nullable=True)          # "" / NULL = last one worked
    server_backup_file = db.Column(db.Text, nullable=True)
    server_backup_size = db.Column(db.BigInteger, nullable=True)
    server_backup_note = db.Column(db.Text, nullable=True)
    # "May be overwritten by the restore drill" (services/restore_drill): a lab
    # device an administrator gave away for it. Nothing else reads it.
    drill_target = db.Column(db.Boolean, nullable=False, default=False)
    # --- Maintenance mode (visibility gate) -----------------------------
    # True => the appliance is HIDDEN from anyone lacking the
    # 'appliances.view_maintenance' permission (operators / read-only).
    # Admins still see it (with a badge) and can use it for testing.
    # Enforced ONLY through models.visible_appliances /
    # visible_appliance_or_404 — never a stored 'hidden' flag. Default
    # False so every existing device stays visible after the migration.
    maintenance = db.Column(db.Boolean, nullable=False, default=False)
    # --- HA cluster (self-referential) ----------------------------------
    # node 0 = logical cluster container; members = ordinary appliances
    # pointing at node 0 via parent_id. See docs/superpowers/plans.
    is_cluster = db.Column(db.Boolean, nullable=False, default=False)
    is_cluster_member = db.Column(db.Boolean, nullable=False, default=False)
    parent_id = db.Column(
        db.Integer, db.ForeignKey('appliances.id', ondelete='CASCADE'),
        nullable=True, index=True,
    )
    ha_mode = db.Column(db.String(16), nullable=True)        # 'per_node'|'vip' (node 0)
    ha_role_hint = db.Column(db.String(16), nullable=True)   # 'primary'|'secondary' (member identity)
    ha_vip = db.Column(db.String(253), nullable=True)        # shared management VIP (vip mode)
    # Physical inventory — documentation only (not derived from the live device).
    hw_type = db.Column(db.String(16), nullable=False, default="unknown")  # 'hardware'|'vm'|'unknown'
    model = db.Column(db.String(128), nullable=True)        # e.g. "FortiWeb 600F"
    firmware = db.Column(db.String(64), nullable=True)      # last-known OS version string from system status
    # WHEN that string was last confirmed against the live device
    # (services.firmware_probe.refresh). NULL = never verified. Deliberately
    # separate from updated_at: a row edited in the UI is not a row whose
    # firmware was observed, and a consumer correlating this version against a
    # CVE feed needs to know which of the two it is looking at.
    firmware_checked_at = db.Column(db.DateTime, nullable=True)
    # --- The name the DEVICE calls itself -------------------------------
    # Read off the SAME status call firmware_probe already makes (FortiWeb:
    # ``hostName``) — never a second request, because the "exactly one status
    # call" property is what makes that module safe to expose on /api/v1.
    #
    # Deliberately NOT the same thing as ``name``: ``name`` is the label an
    # operator typed into SATOM and ``host`` is how SATOM reaches the box.
    # In this laboratory all three happen to agree, which is precisely why a
    # fixture that only exercises the agreeing case proves nothing — see the
    # divergent-hostname guard in tests/test_device_hostname.py.
    device_hostname = db.Column(db.String(255), nullable=True)
    # WHEN that name was last observed. Separate from firmware_checked_at
    # because the two do not move together: FortiAuthenticator's status
    # payload carries a firmware string and NO hostname at all (measured on
    # fac01, 2026-08-27), so one timestamp would attest a hostname that was
    # never read.
    device_hostname_at = db.Column(db.DateTime, nullable=True)
    # --- What the chassis calls ITSELF (2026-08-30) ----------------------
    # Read off the same status payload as the firmware and the hostname —
    # every reader in firmware_probe was already extracting it to guess
    # hw_type and discarding it. NULL/"" means "never observed", never "this
    # box has no serial".
    #
    # This column is the CURRENT value, and it dies with the row: everything
    # hanging off appliances.id is ON DELETE CASCADE, so de-registering a
    # device would take its serial with it. The record that has to survive
    # that — and that gives a file on the backup server an owner — is
    # models_identity.DeviceIdentity, which deliberately has no foreign key.
    serial = db.Column(db.String(64), nullable=True)
    serial_checked_at = db.Column(db.DateTime, nullable=True)
    datasheet_filename = db.Column(db.String(256), nullable=True)  # original PDF name; file on disk is <id>.pdf

    @property
    def display_host(self) -> str:
        """Identifier to print: the device's own hostname, else the address."""
        return display_host(self)

    @property
    def host_title(self) -> str:
        """Tooltip that keeps the printed identifier honest."""
        return host_title(self)

    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(
        db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False
    )

    # Cached connectivity status, populated by status probes (see probe_status).
    last_status = db.Column(db.String(16), nullable=False, default="unknown")
    last_checked_at = db.Column(db.DateTime, nullable=True)

    # Documented physical interfaces (manual; replace-all on edit). Cascade so
    # deleting an appliance removes its interface rows.
    interfaces = db.relationship(
        "ApplianceInterface",
        backref="appliance",
        cascade="all, delete-orphan",  # ORM-side cascade (portable; SQLite FK enforcement is off by default)
        order_by="ApplianceInterface.sort_order",
    )

    # Cluster members (node 0 -> p1/p2). ORM cascade so deleting a node 0
    # removes its member rows. remote_side=[id] makes this an adjacency list.
    members = db.relationship(
        'Appliance',
        backref=db.backref('parent', remote_side=[id]),
        cascade='all, delete-orphan',
        single_parent=True,
        foreign_keys='Appliance.parent_id',
        order_by='Appliance.ha_role_hint',
    )

    @property
    def is_standalone(self) -> bool:
        return not self.is_cluster and not self.is_cluster_member

    def cluster_members(self):
        """Member nodes ordered by role hint then name (stable display)."""
        return sorted(self.members, key=lambda m: (m.ha_role_hint or 'zz', m.name))

    @property
    def verify_ssl(self) -> bool:
        """Whether connections to this appliance verify its TLS certificate
        (public roots plus the trust store -- clients/base.py).

        A cluster member answers with its cluster's (node 0's) setting. Until
        SA-0012 every member kept the value copied when it was created -- or
        its own, when an existing appliance was attached -- so ticking "Verify
        SSL certificate" on the cluster page changed nothing: in per-node mode
        every connection goes to a member, and the members went on connecting
        unverified while the cluster page said "Yes". Every reader (the
        product clients, rediscovery, attack log, observability) goes through
        here, so none of them can pick the member's stale value again."""
        parent = self.parent if self.is_cluster_member else None
        own = parent.own_verify_ssl if parent is not None else self.own_verify_ssl
        return True if own is None else bool(own)   # None = not flushed: column default

    @verify_ssl.setter
    def verify_ssl(self, value) -> None:
        self.own_verify_ssl = bool(value)

    @property
    def verify_ssl_inherited(self) -> bool:
        """True when ``verify_ssl`` comes from the cluster, not this row."""
        return bool(self.is_cluster_member and self.parent is not None)

    @property
    def tls_name(self):
        """The name the certificate must carry, or None to check the host.

        Verification stays complete: the chain is validated against the trust
        store exactly as before, only the NAME compared is this one instead of
        the address connected to (SA-0015: an HA pair syncs one certificate
        that names the cluster, so every member failed with "IP address
        mismatch" as soon as verification was on). A member follows its
        cluster, like ``verify_ssl``."""
        parent = self.parent if self.is_cluster_member else None
        raw = (parent.own_tls_server_name if parent is not None
               else self.own_tls_server_name)
        return (raw or "").strip() or None

    @tls_name.setter
    def tls_name(self, value) -> None:
        self.own_tls_server_name = (value or "").strip() or None

    @property
    def password(self) -> str:
        # Where this credential lives is CONFIGURATION, not code: by default
        # it is the local Fernet column below and nothing else is contacted.
        # See ``services.secret_backend`` for the three modes.
        from .services import secret_backend
        vaulted = secret_backend.get_appliance_password(self.name)
        if vaulted is not None:
            return vaulted
        local = _fernet().decrypt(self.password_enc.encode()).decode()
        if local == secret_backend.VAULT_SENTINEL:
            # The column says the vault owns this credential and the vault did
            # not answer, so there is nothing here to send. Returning the marker
            # would put the literal "__stored-in-vault__" in a login form: the
            # appliance replies 401 and the operator reads "wrong password"
            # instead of "this process cannot reach the vault". That is not a
            # hypothetical — a scheduler still running pre-vault code did
            # exactly this the day the local copies were removed.
            raise RuntimeError(
                "the vault owns the password for %r and this process could not "
                "read it (vault mode is not active here)" % (self.name or "?"))
        return local

    @password.setter
    def password(self, plaintext: str) -> None:
        from .services import secret_backend
        stored = False
        try:
            stored = secret_backend.put_appliance_password(self, plaintext)
        except Exception:
            # In ``vault`` mode a failed write must not fall through to a local
            # write: the operator would believe the secret moved when it did not.
            if secret_backend.authoritative():
                raise
            import logging as _logging
            _logging.getLogger(__name__).warning(
                "vault: could not mirror the password for %r, keeping the "
                "local copy", self.name, exc_info=True)
        if stored and secret_backend.authoritative():
            # The vault owns it. The column keeps a readable marker rather than
            # a stale password — a stale one still opens sessions.
            self.password_enc = _fernet().encrypt(
                secret_backend.VAULT_SENTINEL.encode()).decode()
        else:
            self.password_enc = _fernet().encrypt(plaintext.encode()).decode()

    def set_password(self, plaintext: str) -> None:
        self.password = plaintext

    @property
    def has_ssh_password(self) -> bool:
        """A separate CLI login is configured (vault or local column)."""
        return bool(self.ssh_password_enc)

    @property
    def ssh_login(self) -> str:
        """The user an SSH session logs in as: the separate CLI user when one
        is set, otherwise the API user."""
        return (self.ssh_username or "").strip() or self.username

    @property
    def ssh_secret(self) -> str:
        """The secret an SSH session sends: the separate CLI login when one is
        set, otherwise the API credential (FortiWeb/FortiADC/FortiGate admins
        log in to both with the same password)."""
        if not self.ssh_password_enc:
            return self.password
        from .services import secret_backend
        vaulted = secret_backend.get_appliance_ssh_password(self.name)
        if vaulted is not None:
            return vaulted
        local = _fernet().decrypt(self.ssh_password_enc.encode()).decode()
        if local == secret_backend.VAULT_SENTINEL:
            # Same reason as ``password``: never send the marker as a password.
            raise RuntimeError(
                "the vault owns the SSH password for %r and this process could "
                "not read it (vault mode is not active here)" % (self.name or "?"))
        return local

    def set_ssh_password(self, plaintext: str | None) -> None:
        """Set the separate CLI login; empty/None removes it (SSH then uses
        ``password`` again). Vault semantics mirror the ``password`` setter."""
        from .services import secret_backend
        if not plaintext:
            if self.ssh_password_enc:
                secret_backend.put_appliance_ssh_password(self, "")
            self.ssh_password_enc = None
            return
        stored = False
        try:
            stored = secret_backend.put_appliance_ssh_password(self, plaintext)
        except Exception:
            if secret_backend.authoritative():
                raise
            import logging as _logging
            _logging.getLogger(__name__).warning(
                "vault: could not mirror the SSH password for %r, keeping the "
                "local copy", self.name, exc_info=True)
        value = (secret_backend.VAULT_SENTINEL
                 if stored and secret_backend.authoritative() else plaintext)
        self.ssh_password_enc = _fernet().encrypt(value.encode()).decode()

    # -- SNMP community (services/snmp_collect) ----------------------------
    @property
    def has_snmp_community(self) -> bool:
        return bool(self.snmp_community_enc)

    @property
    def snmp_community(self) -> str:
        """The v2c community string; same vault/local contract as ``password``."""
        from .services import secret_backend
        vaulted = secret_backend.get_field(
            secret_backend.appliance_path(self.name), "snmp_community")
        if vaulted:
            return vaulted
        if not self.snmp_community_enc:
            return ""
        local = _fernet().decrypt(self.snmp_community_enc.encode()).decode()
        if local == secret_backend.VAULT_SENTINEL:
            raise RuntimeError(
                "the vault owns the SNMP community for %r and this process could "
                "not read it (vault mode is not active here)" % (self.name or "?"))
        return local

    def set_snmp_community(self, plaintext: str | None) -> None:
        """Set the community; empty/None removes it. Vault semantics mirror
        the password setters: the vault copy is authoritative when it is the
        only store, and a failed mirror keeps the local copy otherwise."""
        from .services import secret_backend
        path = secret_backend.appliance_path(self.name)
        if not plaintext:
            if self.snmp_community_enc and secret_backend.active():
                try:
                    secret_backend.put_field(path, "snmp_community", "")
                except Exception:  # noqa: BLE001 - removal must not need the vault
                    pass
            self.snmp_community_enc = None
            return
        stored = False
        try:
            if (self.name or "").strip():
                stored = secret_backend.put_field(path, "snmp_community", plaintext)
        except Exception:
            if secret_backend.authoritative():
                raise
            import logging as _logging
            _logging.getLogger(__name__).warning(
                "vault: could not mirror the SNMP community for %r, keeping the "
                "local copy", self.name, exc_info=True)
        value = (secret_backend.VAULT_SENTINEL
                 if stored and secret_backend.authoritative() else plaintext)
        self.snmp_community_enc = _fernet().encrypt(value.encode()).decode()

    def _own_client(self, timeout: float = 30.0):
        """The vendor client for THIS row's own host/creds (no HA resolution)."""
        from .clients.fortiweb import FortiWebClient
        from .clients.fortiadc import FortiADCClient
        from .clients.fortianalyzer import FortiAnalyzerClient
        from .clients.fortiauthenticator import FortiAuthenticatorClient
        from .clients.fortigate import FortiGateClient
        if self.kind == "fortiadc":
            return FortiADCClient(self, timeout=timeout)
        if self.kind == "fortianalyzer":
            return FortiAnalyzerClient(self, timeout=timeout)
        # FortiAuthenticator used to fall through to the FortiWeb client, so
        # every GENERIC caller spoke the wrong dialect to a FAC: probe_status()
        # reported fac01 OFFLINE (measured 2026-08-09) while its own client
        # answered fine. Callers that knew about it hand-built the right client;
        # the ones that did not just got a wrong answer, quietly.
        if self.kind == "fortiauthenticator":
            return FortiAuthenticatorClient(self, timeout=timeout)
        if self.kind == "fortigate":
            return FortiGateClient(self, timeout=timeout)
        return FortiWebClient(self, timeout=timeout)

    def build_client(self, timeout: float = 30.0):
        """Vendor client for this appliance. For a cluster node 0 this resolves
        to the live write target (primary member, or the VIP) so callers never
        need to know about HA; standalone appliances are unaffected."""
        if self.is_cluster:
            from .services.ha import resolve_write_target
            target = resolve_write_target(self)
            client = target._own_client(timeout=timeout)
            # An HA pair with ADOMs is one container per ADOM over the same
            # members: the container of adom x2 speaks in x2, whatever ADOM the
            # member row was registered in (before 2026-12-17 it spoke in the
            # ADOM of the member row).
            own = (self.vdom or "").strip()
            if target is not self and own and self.kind == "fortiweb" and hasattr(client, "_vdom"):
                client._vdom = own
            return client
        return self._own_client(timeout=timeout)

    def probe_status(self, timeout: float = 6.0) -> str:
        """Live connectivity probe -> 'online' | 'offline'.

        No DB WRITES, so it is safe to call from a worker thread — but the
        CREDENTIAL path does READ the database (services.secret_backend, to
        learn whether a vault owns this password), so the caller still owes
        this method an app context. That distinction is what the old one-line
        docstring got wrong; see ``_probe_in_own_context`` in
        ``app/api/appliances.py``.
        """
        try:
            self.build_client(timeout=timeout).status_check()
            return "online"
        except Exception as exc:
            # "offline" is a perfectly believable answer, which is why a broken
            # probe survived 3.5 weeks without anyone noticing. The appliance
            # is named: a warning that does not say WHICH one failed sends the
            # operator to check all nine.
            import logging as _logging
            _logging.getLogger(__name__).warning(
                "probe: %s reported offline: %s", self.name or "?", exc)
            return "offline"

    @property
    def fw_version(self) -> str:
        """Short X.Y.Z firmware version, taken from the live firmware string
        (authoritative running OS) and falling back to the documented model."""
        import re as _re
        for src in (self.firmware, self.model):
            if src:
                m = _re.search(r"\d+\.\d+(?:\.\d+)?", src)
                if m:
                    return m.group(0)
        return ""

    @property
    def kind_badge(self) -> str:
        """Compact type+version label for the appliances table.
        fortiweb -> FW_VM_7.6.8 / FW_HW_7.6.8 (FW_7.6.8 if platform unknown);
        fortiadc -> FADC."""
        if self.kind == "fortiadc":
            return "FADC"
        if self.kind == "fortiweb":
            plat = {"vm": "VM", "hardware": "HW"}.get((self.hw_type or "").lower())
            ver = self.fw_version
            parts = ["FW"]
            if plat:
                parts.append(plat)
            if ver:
                parts.append(ver)
            return "_".join(parts)
        return self.kind

    @property
    def kind_tooltip(self) -> str:
        """Full, human-readable version detail for the badge hover."""
        parts = []
        if self.firmware:
            parts.append(f"Firmware: {self.firmware}")
        if self.model:
            parts.append(f"Model: {self.model}")
        plat = {"vm": "Virtual (VM)", "hardware": "Hardware appliance"}.get((self.hw_type or "").lower())
        if plat:
            parts.append(f"Platform: {plat}")
        return "\n".join(parts) if parts else (self.kind or "")

    @property
    def tag_list(self) -> list[str]:
        return _parse_tags(self.tags)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "kind": self.kind,
            "host": self.host,
            "port": self.port,
            "username": self.username,
            "verify_ssl": self.verify_ssl,
            "verify_ssl_inherited": self.verify_ssl_inherited,
            "tls_server_name": self.tls_name,
            "maintenance": bool(self.maintenance),
            "vdom": self.vdom,
            "tags": self.tag_list,
            "department": self.department,
            "zone": self.zone,
            "line": self.line,
            "is_cluster": bool(self.is_cluster),
            "is_cluster_member": bool(self.is_cluster_member),
            "parent_id": self.parent_id,
            "ha_mode": self.ha_mode,
            "ha_role_hint": self.ha_role_hint,
            "ha_vip": self.ha_vip,
            "ssh_port": self.ssh_port,
            "ssh_username": self.ssh_username,
            "hw_type": self.hw_type or "unknown",
            "model": self.model,
            "datasheet_filename": self.datasheet_filename,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "status": self.last_status or "unknown",
            "last_checked_at": self.last_checked_at.isoformat() if self.last_checked_at else None,
        }

    def inventory_view(self) -> dict[str, Any]:
        """Read-only physical-inventory payload for the architecture modal.

        Pure data (no URLs); the view layer adds datasheet/detail URLs since
        ``url_for`` needs an application/request context.
        """
        return {
            "id": self.id,
            "name": self.name,
            "kind": self.kind,
            "hw_type": self.hw_type or "unknown",
            "model": self.model or "",
            "host": self.host,
            "port": self.port,
            "vdom": self.vdom or "",
            "zone": self.zone or "",
            "line": self.line or "",
            "department": self.department or "",
            "status": self.last_status or "unknown",
            "has_datasheet": bool(self.datasheet_filename),
            "datasheet_filename": self.datasheet_filename or "",
            "interfaces": [
                i.to_dict()
                for i in sorted(self.interfaces, key=lambda x: (x.sort_order or 0, x.id or 0))
            ],
        }

    def __repr__(self) -> str:
        return f"<Appliance {self.name!r} kind={self.kind!r} host={self.host!r}>"


# ---------------------------------------------------------------------------
# Appliance visibility — the maintenance-mode gate (SINGLE choke point).
#
# Every USER-FACING appliance listing must route through visible_appliances();
# every user-facing by-id load through visible_appliance_or_404(). Background
# services (bulk, device_sync, scheduled actions, deep capture) intentionally
# act on the WHOLE fleet and keep using the raw query, so an admin's automation
# still reaches a maintenance box — that is the point of maintenance mode.
# ---------------------------------------------------------------------------

VIEW_MAINTENANCE_PERM = "appliances.view_maintenance"


def can_view_maintenance(user=None) -> bool:
    """True if *user* (default: the logged-in user) may see maintenance-mode
    appliances. Fails CLOSED on any error / anonymous user (cannot see)."""
    if user is None:
        from flask_login import current_user
        user = current_user
    try:
        return bool(getattr(user, "is_authenticated", False)) and user.can(VIEW_MAINTENANCE_PERM)
    except Exception:  # noqa: BLE001 — visibility must never crash a page; deny.
        return False


def visible_appliances(query=None, user=None):
    """Scope an Appliance query to what *user* may see: maintenance-mode rows
    are dropped unless the user holds ``appliances.view_maintenance``, and the
    active ADOM only sees its own product's devices (FortiADC -> fortiadc,
    FortiWeb -> fortiweb plus legacy rows with no kind, Global/workers -> all)."""
    q = Appliance.query if query is None else query
    from .services.product_scope import scope_appliance_query
    q = scope_appliance_query(q, Appliance.kind)
    if can_view_maintenance(user):
        return q
    return q.filter(Appliance.maintenance.is_(False))


def visible_appliance_or_404(id, user=None):
    """Load one appliance by id, but abort 404 (never 403 — do not confirm the
    row exists) when it is in maintenance and *user* may not see it, or when it
    belongs to another ADOM.

    The ADOM half was missing until 2026-08-06: :func:`visible_appliances`
    scoped the LIST while this loader read the table directly, so every
    by-id route (detail, edit, delete, backups, console, the API) answered 200
    for another product's device to anyone who knew the id. A page that hides a
    row and then serves it one URL away is not scoped — it is decorated."""
    from flask import abort
    from .services.product_scope import scope_appliance_query
    q = scope_appliance_query(Appliance.query.filter(Appliance.id == id),
                              Appliance.kind)
    a = q.first()
    if a is None or (a.maintenance and not can_view_maintenance(user)):
        abort(404)
    return a


# ---------------------------------------------------------------------------
# CHASSIS grouping — several Appliance rows that are ONE physical device.
#
# A FortiWeb in ADOM mode partitions its CONFIG, not its hardware. The
# authentication token carries one ADOM (``Appliance.vdom``) and there is no
# per-request override, so a multi-ADOM device can only be registered as one
# row per ADOM. Verified live on fortiweb09 (7.6.8, adom-admin enable):
#
#   * ``server-policy/policy`` differs per ADOM — that is the partition.
#   * ``system/interface`` and ``system/vip`` are IDENTICAL from every ADOM —
#     the network is a property of the chassis, not of the ADOM.
#
# So three rows are three views of one CPU, one RAM budget, one set of ports
# and one credential. Anything that treats them as three devices — capacity
# headroom, scrape scheduling, "migrate this policy to another FortiWeb" — is
# answering a question about hardware with a count of rows.
#
# The key is DERIVED from (kind, host, port) and never stored. A stored group
# id is one more thing that can disagree with reality after an edit; two rows
# that dial the same address and port ARE the same box, and nothing an
# operator types can make that false.
# ---------------------------------------------------------------------------

def chassis_key(appl) -> str | None:
    """Stable identity of the PHYSICAL device behind an appliance row.

    ``None`` when the row has no connection of its own — an HA cluster node 0
    in per-node mode is a logical container, and grouping every such
    container under one "no host" bucket would merge unrelated clusters."""
    host = (getattr(appl, "host", "") or "").strip().lower()
    if not host or getattr(appl, "is_cluster", False):
        return None
    return "%s|%s|%s" % (getattr(appl, "kind", "") or "", host,
                         getattr(appl, "port", None) or 443)


def chassis_siblings(appl, *, include_self: bool = True) -> list["Appliance"]:
    """Every appliance row that is the SAME physical device as ``appl``.

    Ordered by name so callers render a stable list. Returns ``[appl]`` (or
    ``[]``) when the row has no chassis key — an unknown grouping must degrade
    to "this row alone", never to "every ungrouped row"."""
    key = chassis_key(appl)
    if key is None:
        return [appl] if include_self else []
    rows = (Appliance.query
            .filter(Appliance.kind == appl.kind,
                    Appliance.host == appl.host,
                    Appliance.port == appl.port,
                    Appliance.is_cluster.is_(False))
            .order_by(Appliance.name).all())
    if not include_self:
        rows = [r for r in rows if r.id != appl.id]
    return rows


#: ADOM names that mean "this row administers the BOX, not a partition of it".
#: A FortiWeb always has ``root``; a row with no vdom at all is a device that
#: was registered before ADOMs were turned on, which is the same thing.
DEVICE_SCOPE_ADOMS: frozenset[str] = frozenset({"", "root"})


def chassis_device_row(appl):
    """The ONE row of this chassis that speaks for the HARDWARE.

    Firmware, the config-backup vault and the CLI console act on the box:
    a FortiWeb in ADOM mode has one flash partition, one boot image and one
    ``execute backup`` that contains EVERY ADOM (verified 2026-08-18 — a full
    backup pulled from an ADOM row still emits the whole tree). Offering those
    verbs once per ADOM row therefore offers the same action three times, and
    an operator who "restored adom_dev" would have restored the other two.

    Preference is ``root`` (or no ADOM at all), because that is the domain the
    device itself calls global. When NO sibling is registered in root — a
    chassis onboarded only as ``adom_a``/``adom_b`` — the first row by name
    carries it instead: a device whose root credential nobody typed must still
    be upgradable, and picking deterministically is what keeps the button in
    the same place between two renders.

    Returns ``appl`` itself for anything that is not a shared chassis (a
    standalone device, an HA cluster node 0), so single-ADOM devices behave
    exactly as they did before this existed.
    """
    siblings = chassis_siblings(appl)
    if not siblings:
        return appl
    for row in siblings:
        if (getattr(row, "vdom", "") or "").strip().lower() in DEVICE_SCOPE_ADOMS:
            return row
    return siblings[0]


def owns_device_scope(appl) -> bool:
    """True when *appl* is the row that may run device-wide actions.

    Always True for a device that is registered once — the gate exists to
    collapse duplicates, never to take a verb away from a device that has only
    one row to offer it on."""
    owner = chassis_device_row(appl)
    return owner is None or owner.id == getattr(appl, "id", None)


def chassis_tally(rows) -> tuple[int, int]:
    """Count PHYSICAL devices and registered ADOMs across *rows*.

    ``len(rows)`` answers "how many credentials are registered", which is not
    the number an operator reads off a card labelled with a device icon: a
    FortiWeb in ADOM mode is one row per ADOM (see :func:`chassis_key`), so a
    fleet of two boxes reported five. Folding by chassis key is the same rule
    the roster tree groups by, so the card and the tree cannot disagree.

    ADOMs are counted as ``(chassis, ADOM)`` PAIRS, never as distinct names:
    two appliances each partitioned into ``root`` are two administrative
    domains, and deduplicating by name would report half the partitions the
    fleet has. ``root`` counts, because it is the domain the device itself
    administers and the row that owns the chassis verbs
    (:func:`chassis_device_row`) is registered in it — the tree's own badge
    already reads "ADOM \u00b7 4" for a box with three extra rows.

    A row with no chassis of its own (an HA cluster container, which has no
    host to dial) stays distinct: each is one device, and folding them into a
    shared "no host" bucket would merge unrelated clusters into one.
    """
    devices, adoms = set(), set()
    for row in rows:
        key = chassis_key(row)
        if key is None:
            key = "row:%s" % (getattr(row, "id", None) or id(row))
        devices.add(key)
        adom = (getattr(row, "vdom", "") or "").strip().lower()
        if adom:
            adoms.add((key, adom))
    return len(devices), len(adoms)


def display_host(appl) -> str:
    """What to print where a row is identified: the device's own hostname if
    we have observed one, else the management address.

    ONE author, called from every template that shows the identifier. Three
    templates each deciding this for themselves is how the workspace came to
    show an IP while the breadcrumb above it showed a name.
    """
    return (getattr(appl, "device_hostname", "") or "").strip() \
        or (getattr(appl, "host", "") or "")


def host_title(appl) -> str:
    """The qualification the printed identifier needs, in one place.

    Three templates writing their own version of this sentence is how the two
    halves of a claim drift apart. Empty string when there is nothing to
    qualify — a row still showing its management address needs no tooltip
    explaining that it is a management address.
    """
    name = (getattr(appl, "device_hostname", "") or "").strip()
    if not name:
        return ""
    addr = (getattr(appl, "host", "") or "")
    out = f"Hostname reported by the device — reached at {addr}"
    if hostname_is_shared(appl):
        # NOT "this ADOM is called X": the chassis is, and its other ADOM rows
        # answer with the same name.
        out += (f"; {name} is the chassis, shared with the other ADOMs "
                "registered on it")
    return out


def hostname_is_shared(appl) -> bool:
    """True when this row's hostname belongs to a CHASSIS it shares.

    An ADOM row is one of several rows on one box, and the box answers with
    one hostname for all of them. Showing that name with no qualification
    reads as "this ADOM is called fortiweb12", which is a different claim.
    """
    if not (getattr(appl, "device_hostname", "") or "").strip():
        return False
    # ``vdom`` is set to 'root' on every FortiWeb, ADOM mode or not (measured
    # on fortiweb12/13, 2026-08-27), so its mere presence proves nothing. What
    # proves it is the operator having named the row ``<device>@<adom>`` —
    # which appliance_name_parts already decides, and is not re-decided here.
    stem, adom = appliance_name_parts(appl)
    return bool(adom) and stem != (getattr(appl, "name", "") or "").strip()


def appliance_name_parts(appl) -> tuple[str, str]:
    """Split a device row into the parts a menu should stack: (device, adom).

    A FortiWeb in ADOM mode is one row per ADOM (see chassis_key above), and
    operators name those rows ``<device>@<adom>`` BY HAND -- nothing in this
    codebase composes or enforces that string. So the ADOM half is read from
    ``vdom``, the field the auth token actually carries, and the suffix is
    stripped only when it matches that field exactly. A row named
    ``fortiweb09@adom_dev`` whose vdom is ``adom_prod`` therefore keeps its
    whole name: trusting the text after '@' would print a domain this row is
    not administering, which is worse than printing a long name.

    Returns ``(name, "")`` when there is no ADOM, so a single-ADOM device
    renders exactly as it did before.
    """
    name = (getattr(appl, "name", "") or "").strip()
    adom = (getattr(appl, "vdom", "") or "").strip()
    if not adom:
        return name, ""
    suffix = "@" + adom
    if len(name) > len(suffix) and name.lower().endswith(suffix.lower()):
        return name[:-len(suffix)].rstrip(), adom
    return name, adom


# ---------------------------------------------------------------------------
# ApplianceInterface — documented physical port and what it connects to.
# Manual documentation (not pulled from the device); rebuilt replace-all when
# the appliance is edited. Removed with its appliance via ON DELETE CASCADE.
# ---------------------------------------------------------------------------

# What a port is FOR. Discovery can read a port's name, media type and address
# off the device; it can NOT read its PURPOSE, because the device does not
# model one — 'port3 carries client traffic' is a fact about the network, not
# about the appliance. That is why this is operator-authored and why a
# cross-box clone cannot infer it: two boxes can both have a 'port3' and mean
# entirely different networks by it (see services.policy_ops interface gate).
#
# 'unspecified' is the honest default for every row that predates the field —
# it means NOT DECLARED, and it is deliberately distinct from 'other', which
# means the operator looked and none of the roles fit. A gate that treated
# "never declared" as "declared and unmatched" would report agreement between
# two devices that have simply both been left blank.
INTERFACE_ROLES: tuple[tuple[str, str], ...] = (
    ("unspecified", "Not declared"),
    ("management", "Management (GUI / API / SSH)"),
    ("traffic_in", "Traffic — front-side (clients / VIPs)"),
    ("traffic_out", "Traffic — back-side (real servers / pools)"),
    ("traffic_both", "Traffic — one-arm (front + back)"),
    ("inline_pair", "Inline inspection pair member"),
    ("ha_sync", "HA heartbeat / config sync"),
    ("ha_reserved", "HA reserved management"),
    ("mirror", "Traffic mirror / sniffer (span)"),
    ("unused", "Unused"),
    ("other", "Other (see notes)"),
)
INTERFACE_ROLE_KEYS: tuple[str, ...] = tuple(k for k, _ in INTERFACE_ROLES)
#: Roles that carry DATA-PLANE traffic — the ones a Server Policy's VIP, block
#: port or capture port can legitimately be bound to. Used by the clone/migrate
#: interface gate to tell "the destination has a port with that name" from "the
#: destination has a port with that name AND it is a traffic port".
INTERFACE_TRAFFIC_ROLES: frozenset[str] = frozenset(
    {"traffic_in", "traffic_out", "traffic_both", "inline_pair", "mirror"}
)


def interface_role_label(role: str | None) -> str:
    """Human label for a stored role key ('' / unknown → 'Not declared')."""
    key = (role or "unspecified").strip() or "unspecified"
    for k, label in INTERFACE_ROLES:
        if k == key:
            return label
    return key


def clean_interface_role(raw: str | None) -> str:
    """Normalise a posted role to the vocabulary; anything unknown becomes
    'unspecified' rather than being stored verbatim — a free-text role would
    make the gate below compare strings nobody agreed on."""
    key = (raw or "").strip().lower()
    return key if key in INTERFACE_ROLE_KEYS else "unspecified"


class ApplianceInterface(db.Model):
    __tablename__ = "appliance_interfaces"

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(
        db.Integer,
        db.ForeignKey("appliances.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name = db.Column(db.String(64), nullable=False, default="")          # e.g. "port1"
    if_type = db.Column(db.String(64), nullable=True)                    # e.g. "10G SFP+"
    #: WHAT THE PORT IS FOR — one of INTERFACE_ROLE_KEYS. Declared by the
    #: operator at device registration; never overwritten by rediscovery.
    role = db.Column(db.String(32), nullable=False, default="unspecified")
    #: The L3 segment this port sits on, free text ("DMZ / VLAN 20"). Two
    #: appliances agreeing on a port NAME prove nothing; this is the field a
    #: human reads when the gate says "same name, verify the network".
    segment = db.Column(db.String(128), nullable=True)
    connected_to = db.Column(db.String(256), nullable=True)             # peer device + port
    ip_address = db.Column(db.String(64), nullable=True)
    notes = db.Column(db.Text, nullable=True)
    sort_order = db.Column(db.Integer, nullable=False, default=0)

    @property
    def role_label(self) -> str:
        return interface_role_label(self.role)

    @property
    def carries_traffic(self) -> bool:
        return (self.role or "") in INTERFACE_TRAFFIC_ROLES

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name or "",
            "if_type": self.if_type or "",
            "role": self.role or "unspecified",
            "role_label": self.role_label,
            "segment": self.segment or "",
            "connected_to": self.connected_to or "",
            "ip_address": self.ip_address or "",
            "notes": self.notes or "",
            "sort_order": self.sort_order or 0,
        }

    def __repr__(self) -> str:
        return f"<ApplianceInterface {self.name!r} of appliance={self.appliance_id}>"


# ---------------------------------------------------------------------------
# ApplianceNic - cached hardware address per port.
#
# Deliberately SEPARATE from ApplianceInterface: that table is operator-authored
# documentation and is rebuilt replace-all whenever the appliance is edited, so
# a machine-populated MAC would be wiped by the next save. MACs are not exposed
# by the REST cmdb on any of the three products (verified live), so they are
# probed with a read-only CLI command over SSH and cached here.
# ---------------------------------------------------------------------------

class ApplianceNic(db.Model):
    __tablename__ = "appliance_nics"

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(
        db.Integer,
        db.ForeignKey("appliances.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name = db.Column(db.String(64), nullable=False, default="")     # e.g. "port1"
    mac = db.Column(db.String(32), nullable=True)                   # AA:BB:CC:DD:EE:FF
    source = db.Column(db.String(16), nullable=False, default="cli")
    fetched_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    __table_args__ = (
        db.UniqueConstraint("appliance_id", "name", name="uq_appliance_nic"),
    )

    def __repr__(self) -> str:
        return f"<ApplianceNic {self.name!r} {self.mac!r} of appliance={self.appliance_id}>"


# ---------------------------------------------------------------------------
# AuditLog
# ---------------------------------------------------------------------------

class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    username = db.Column(db.String(64), nullable=False, default="anonymous")
    action = db.Column(db.String(128), nullable=False)
    target = db.Column(db.String(256), nullable=True, default="")
    extra = db.Column(db.Text, nullable=True, default="{}")   # JSON-serialised dict
    ip_address = db.Column(db.String(45), nullable=True)      # IPv4 or IPv6
    # ADOM/product the action was performed in ('' / NULL = unscoped legacy).
    product = db.Column(db.String(32), nullable=True, default="")
    timestamp = db.Column(
        db.DateTime, default=datetime.utcnow, nullable=False, index=True
    )

    def __repr__(self) -> str:
        return f"<AuditLog {self.action!r} by {self.username!r} at {self.timestamp}>"


# ---------------------------------------------------------------------------
# AppSetting
# ---------------------------------------------------------------------------

class AppSetting(db.Model):
    """Key/value app settings. CONVENTION (product separation): keys are
    global by default (e.g. ``certmgr.*`` — one CA for the whole platform);
    a product-specific setting MUST be namespaced with the product prefix
    (``adc.*`` for FortiADC) so ADOMs never read each other's knobs."""

    __tablename__ = "app_settings"

    key = db.Column(db.String(128), primary_key=True)
    value = db.Column(db.Text, nullable=True)
    updated_at = db.Column(
        db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False
    )

    @classmethod
    def get(cls, key: str, default: str | None = None) -> str | None:
        # Session.get, not the legacy Query.get: same identity-map lookup, and
        # this is the hottest read in the app -- the legacy call raised a
        # LegacyAPIWarning ~23 times per request-test, and the suite kept every
        # one of them (~140k a night) for its summary.
        row = db.session.get(cls, key)
        return row.value if row else default

    @classmethod
    def set(cls, key: str, value: str) -> None:
        row = db.session.get(cls, key)
        if row is None:
            row = cls(key=key)
            db.session.add(row)
        row.value = value
        row.updated_at = datetime.utcnow()
        db.session.commit()

    def __repr__(self) -> str:
        return f"<AppSetting {self.key!r}>"


# ---------------------------------------------------------------------------
# RegistryEndpoint — the DB-backed API endpoint registry
# ---------------------------------------------------------------------------

class RegistryEndpoint(db.Model):
    """One REST endpoint of the API registry (logical name → URN).

    The product's endpoint BASELINE is only the SEED (``services.api_baseline``):
    at boot the registry is reconciled to it once per promotion, and a row whose
    ``updated_by`` is not ``seed``/``baseline:*`` belongs to an operator and is
    never touched.
    Operator edits live here and always win; ``pg_dump`` backs them up with the
    rest of the runtime data. ``enabled=False`` is a SOFT delete — the row must
    stay (an operator row), so the baseline never re-enables the name.

    Two-dimensional key (product, api_version) so a future FortiWeb API v3 or a
    second product (FortiADC) is schema-ready — today everything is
    ``fortiweb`` / ``v2.0``.
    """

    __tablename__ = "registry_endpoints"

    id = db.Column(db.Integer, primary_key=True)
    product = db.Column(db.String(32), nullable=False, default="fortiweb", index=True)
    api_version = db.Column(db.String(16), nullable=False, default="v2.0")
    name = db.Column(db.String(128), nullable=False)
    urn = db.Column(db.String(255), nullable=False)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    updated_by = db.Column(db.String(64), nullable=True)
    updated_at = db.Column(
        db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False
    )

    __table_args__ = (
        db.UniqueConstraint("product", "api_version", "name", name="uq_registry_endpoint_key"),
    )

    def __repr__(self) -> str:
        return f"<RegistryEndpoint {self.name!r} -> {self.urn!r}>"


# ---------------------------------------------------------------------------
# UserSetting — PER-USER preferences (branding, etc.)
# ---------------------------------------------------------------------------

class UserSetting(db.Model):
    """Per-user key/value preferences, persisted in the DB so a user's choices
    (e.g. their personal top-bar banner) survive logout, server restarts and are
    NOT carried in a cookie. Composite PK (user_id, key); rows are removed with
    the owning user via ON DELETE CASCADE."""

    __tablename__ = "user_settings"

    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    key = db.Column(db.String(128), primary_key=True)
    value = db.Column(db.Text, nullable=True)
    updated_at = db.Column(
        db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False
    )

    @classmethod
    def get(cls, user_id: int, key: str, default: str | None = None) -> str | None:
        row = db.session.get(cls, (user_id, key))
        return row.value if row else default

    @classmethod
    def set(cls, user_id: int, key: str, value: str) -> None:
        row = db.session.get(cls, (user_id, key))
        if row is None:
            row = cls(user_id=user_id, key=key)
            db.session.add(row)
        row.value = value
        row.updated_at = datetime.utcnow()
        db.session.commit()

    def __repr__(self) -> str:
        return f"<UserSetting u={self.user_id} {self.key!r}>"

class BugReport(db.Model):
    """A user-submitted bug/problem report, routed to opted-in admins.

    Stored in the DB; an admin resolves it with an optional note, which
    notifies the original reporter (bell badge + email).
    """

    __tablename__ = "bug_reports"

    STATUS_OPEN = "open"
    STATUS_RESOLVED = "resolved"

    id = db.Column(db.Integer, primary_key=True)
    reporter_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True, index=True,
    )
    # Snapshot so the report stays readable even if the user is deleted.
    reporter_username = db.Column(db.String(64), nullable=False, default="")

    title = db.Column(db.String(200), nullable=False)
    body = db.Column(db.Text, nullable=False, default="")
    page_url = db.Column(db.String(500), nullable=True)
    user_agent = db.Column(db.String(500), nullable=True)

    status = db.Column(
        db.String(16), nullable=False, default=STATUS_OPEN, index=True
    )
    resolved_by_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    resolved_at = db.Column(db.DateTime, nullable=True)
    resolution_note = db.Column(db.Text, nullable=True)

    # Cleared->True once the reporter has seen the resolution (dismisses their badge).
    reporter_seen = db.Column(db.Boolean, nullable=False, default=False)

    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    reporter = db.relationship("User", foreign_keys=[reporter_id])
    resolved_by = db.relationship("User", foreign_keys=[resolved_by_id])

    @property
    def is_open(self) -> bool:
        return self.status == self.STATUS_OPEN



# ---------------------------------------------------------------------------
# Template — desired-state library (web port of the desktop ``templates`` table)
# ---------------------------------------------------------------------------

class Template(db.Model):
    """A reusable desired-state object the admin authors once and pushes on
    demand: a Web Protection Profile, a system profile, a Server Policy skeleton
    or a config section. The ``body`` is the JSON payload; it is desired-state
    only and is NEVER a live mirror of a device (the device stays the source of
    truth). Secrets are entered at apply-time and never stored here.
    """

    __tablename__ = "templates"
    __table_args__ = (
        db.UniqueConstraint("kind", "name", "version", name="uq_template_kind_name_version"),
    )

    # Template kinds (mirror the desktop ``services.templates`` constants).
    KIND_WEB_PROTECTION = "web-protection-profile"
    KIND_SERVER_POLICY = "server-policy"
    KIND_SYSTEM = "system-profile"
    KIND_STRUCTURE = "structure"
    KINDS = (KIND_WEB_PROTECTION, KIND_SERVER_POLICY, KIND_SYSTEM, KIND_STRUCTURE)

    # Owning product/ADOM. Everything authored so far is FortiWeb; ADC-side
    # templates will carry 'fortiadc' so lists scope by session product.
    product = db.Column(db.String(32), nullable=False, default="fortiweb")
    # Approval lifecycle (separate from ``locked``: locked == curated/read-only,
    # status == approval state). A template is fleet-deployable only when APPROVED.
    STATUS_PENDING = "pending"
    STATUS_APPROVED = "approved"
    STATUS_REJECTED = "rejected"
    STATUSES = (STATUS_PENDING, STATUS_APPROVED, STATUS_REJECTED)
    # Per-section FortiWeb configuration templates use a ``config:<section>``
    # kind (e.g. ``config:network``) — see the desktop SectionConfigPage.
    KIND_CONFIG_PREFIX = "config:"

    @classmethod
    def config_kind(cls, section: str) -> str:
        """Build the template kind for a FortiWeb config section."""
        return f"{cls.KIND_CONFIG_PREFIX}{section}"

    @classmethod
    def is_valid_kind(cls, kind: str) -> bool:
        """A kind is valid if it is a known kind or a ``config:<section>`` kind."""
        return kind in cls.KINDS or (kind or "").startswith(cls.KIND_CONFIG_PREFIX)

    id = db.Column(db.Integer, primary_key=True)
    kind = db.Column(db.String(64), nullable=False, index=True)
    name = db.Column(db.String(128), nullable=False)
    version = db.Column(db.Integer, nullable=False, default=1)
    body = db.Column(db.Text, nullable=False, default="{}")  # JSON-serialised dict
    exceptions = db.Column(db.Text, nullable=True, default="")  # JSON exceptions blob
    note = db.Column(db.Text, nullable=True, default="")
    author = db.Column(db.String(64), nullable=True, default="")
    locked = db.Column(db.Boolean, nullable=False, default=False)
    status = db.Column(db.String(16), nullable=False, default="pending", index=True)
    reject_reason = db.Column(db.Text, nullable=True, default="")
    reviewed_by = db.Column(db.String(64), nullable=True, default="")
    reviewed_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(
        db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False
    )

    # --- firmware / API stamp (services.template_compat) -------------------
    # The build the body was authored against. FortiWeb answers a cmdb write
    # carrying a field it does not know with 200 and a silent discard, so a
    # body is only meaningful together with the build it came from: this is
    # what lets a later build be COMPARED against it instead of trusted.
    # '' = nobody recorded it (every row that predates the stamp) — never a
    # guessed default.
    PROV_CAPTURED = "captured"   # read off an appliance; firmware measured
    PROV_AUTHORED = "authored"   # typed by hand; firmware chosen by the author
    PROV_ADAPTED = "adapted"     # produced by "Adapt to firmware"
    PROV_LEGACY = "legacy"       # saved before builds were recorded
    PROV_FACTORY = "factory"     # a vendor-predefined object from the factory catalog
    source_firmware = db.Column(db.String(32), nullable=True, default="")
    api_version = db.Column(db.String(16), nullable=True, default="")
    source_appliance_id = db.Column(db.Integer, nullable=True)
    source_appliance = db.Column(db.String(128), nullable=True, default="")
    provenance = db.Column(db.String(16), nullable=True, default="legacy")
    # JSON: the body checked against its OWN build when it was saved.
    compat_check = db.Column(db.Text, nullable=True, default="")
    # JSON {build: verdict}: the builds an approver validated this version for.
    validated_builds = db.Column(db.Text, nullable=True, default="")
    adapted_from_id = db.Column(db.Integer, nullable=True)
    # JSON {build: {key: {field: {"mode": "default"|"set", "value": …}}}}: what
    # the author decided for each field a newer build ADDS. Without it a
    # template "fits" the new build while the device quietly takes defaults.
    field_decisions = db.Column(db.Text, nullable=True, default="")

    @property
    def compat_check_dict(self) -> dict[str, Any]:
        try:
            data = json.loads(self.compat_check or "{}")
            return data if isinstance(data, dict) else {}
        except (ValueError, TypeError):
            return {}

    @property
    def field_decisions_dict(self) -> dict[str, Any]:
        try:
            data = json.loads(self.field_decisions or "{}")
            return data if isinstance(data, dict) else {}
        except (ValueError, TypeError):
            return {}

    @property
    def validated_builds_dict(self) -> dict[str, Any]:
        try:
            data = json.loads(self.validated_builds or "{}")
            return data if isinstance(data, dict) else {}
        except (ValueError, TypeError):
            return {}

    @property
    def body_dict(self) -> dict[str, Any]:
        try:
            data = json.loads(self.body or "{}")
            return data if isinstance(data, dict) else {}
        except (ValueError, TypeError):
            return {}

    @property
    def is_approved(self) -> bool:
        return self.status == self.STATUS_APPROVED

    def __repr__(self) -> str:
        return f"<Template {self.kind}/{self.name} v{self.version}>"


class TemplateReviewEvent(db.Model):
    """Append-only audit trail of a template's approval lifecycle.

    ``Template.reviewed_by`` / ``reviewed_at`` keep only the LATEST review; this
    table is the full history, so the page can show who approved AND who
    rejected (and who revoked) over time, each with a timestamp and reason.
    """

    __tablename__ = "template_review_events"

    ACTION_APPROVE = "approve"
    ACTION_REJECT = "reject"
    ACTION_REVOKE = "unapprove"

    id = db.Column(db.Integer, primary_key=True)
    template_id = db.Column(
        db.Integer, db.ForeignKey("templates.id", ondelete="CASCADE"),
        nullable=False, index=True)
    action = db.Column(db.String(16), nullable=False)
    reviewer = db.Column(db.String(64), nullable=True, default="")
    reason = db.Column(db.Text, nullable=True, default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    def __repr__(self) -> str:
        return (f"<TemplateReviewEvent {self.action} "
                f"t{self.template_id} by {self.reviewer!r}>")


# ---------------------------------------------------------------------------
# Baseline — a NAMED, scoped assembly of approved templates (the "armado").
# Templates carry no scope; the baseline does: it is bound to a zone/line/
# department and composed of several approved templates (one per section, or
# several). This is what Provisioning pushes to the devices that match the scope.
# ---------------------------------------------------------------------------

class Baseline(db.Model):
    __tablename__ = "baselines"
    __table_args__ = (
        db.UniqueConstraint("name", name="uq_baseline_name"),
    )

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(128), nullable=False, index=True)
    # Owning product/ADOM (baselines compose FortiWeb templates today).
    product = db.Column(db.String(32), nullable=False, default="fortiweb")
    # Scope: plain strings matching Appliance.zone/line/department (catalogs live
    # in settings_store). "" / NULL means "any" for that facet.
    zone = db.Column(db.String(128), nullable=True, default="")
    line = db.Column(db.String(128), nullable=True, default="")
    department = db.Column(db.String(128), nullable=True, default="")
    note = db.Column(db.Text, nullable=True, default="")
    author = db.Column(db.String(64), nullable=True, default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(
        db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False
    )

    items = db.relationship(
        "BaselineTemplate",
        backref="baseline",
        cascade="all, delete-orphan",
        order_by="BaselineTemplate.position",
    )

    def __repr__(self) -> str:
        return f"<Baseline {self.name!r} zone={self.zone!r} line={self.line!r}>"


class BaselineTemplate(db.Model):
    """Junction: one approved template composing a baseline, tagged with the
    section it occupies and an ordering position. ``section`` is denormalised
    (derived from the template kind at link time) so the builder can group/sort
    without re-deriving, and so a future WPP-SECTION template slots in cleanly."""

    __tablename__ = "baseline_templates"
    __table_args__ = (
        db.UniqueConstraint("baseline_id", "template_id",
                            name="uq_baseline_template"),
    )

    id = db.Column(db.Integer, primary_key=True)
    baseline_id = db.Column(
        db.Integer, db.ForeignKey("baselines.id", ondelete="CASCADE"),
        nullable=False, index=True)
    template_id = db.Column(
        db.Integer, db.ForeignKey("templates.id", ondelete="CASCADE"),
        nullable=False, index=True)
    section = db.Column(db.String(64), nullable=False, default="")
    position = db.Column(db.Integer, nullable=False, default=0)

    def __repr__(self) -> str:
        return f"<BaselineTemplate b={self.baseline_id} t={self.template_id} {self.section}>"


# ---------------------------------------------------------------------------
# ChangeHistory — audit trail for live (and previewed) FortiWeb config writes
# ---------------------------------------------------------------------------

class ChangeHistory(db.Model):
    """One row per config write attempted through ``services.fortiweb_ops``.

    Records the before/after snapshot, whether it was a dry-run preview, and who
    performed it, so every live mutation (and every preview) is auditable.
    """

    __tablename__ = "change_history"

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(
        db.Integer, db.ForeignKey("appliances.id", ondelete="SET NULL"), nullable=True)
    endpoint = db.Column(db.String(256), nullable=False, default="")
    mkey = db.Column(db.String(256), nullable=True, default="")
    action = db.Column(db.String(16), nullable=False, default="")  # create|update|delete
    before = db.Column(db.Text, nullable=True, default="")          # JSON snapshot
    after = db.Column(db.Text, nullable=True, default="")           # JSON payload
    dry_run = db.Column(db.Boolean, nullable=False, default=True)
    username = db.Column(db.String(64), nullable=True, default="")
    ts = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    # What an undo needs (services.change_undo): the sub-table row of a FortiWeb
    # write, the parent of a FortiADC child row (NULL: not a child), the error of
    # a write the device refused, and the change this one undoes ("h12", "s34").
    sub_mkey = db.Column(db.String(256), nullable=False, default="", server_default="")
    pkey = db.Column(db.String(256), nullable=True)
    error = db.Column(db.Text, nullable=False, default="", server_default="")
    undo_of = db.Column(db.String(24), nullable=False, default="", server_default="")

    __table_args__ = (db.Index("ix_change_history_appliance_ts", "appliance_id", "ts"),)

    def __repr__(self) -> str:
        return f"<ChangeHistory {self.action} {self.endpoint} dry={self.dry_run}>"


# ---------------------------------------------------------------------------
# ScheduledAction — the admin's automation calendar (web port of the desktop
# ``scheduled_action`` table). Fired ONLY by the dedicated scheduler sidecar,
# never by the gunicorn web workers (which would fire each job N times).
# ---------------------------------------------------------------------------

class ScheduledAction(db.Model):
    __tablename__ = "scheduled_action"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(128), nullable=False, default="")
    scope = db.Column(db.String(16), nullable=False, default="admin")  # admin|user
    # ADOM/product owning this automation (the catalog is FortiWeb today).
    product = db.Column(db.String(32), nullable=False, default="fortiweb")
    action = db.Column(db.String(64), nullable=False)                  # catalog key
    targets = db.Column(db.Text, nullable=False, default="[]")         # JSON appliance ids ([]=fleet)
    params = db.Column(db.Text, nullable=False, default="{}")          # JSON params
    schedule_kind = db.Column(db.String(16), nullable=False, default="once")  # once|interval|daily|weekly|monthly
    schedule = db.Column(db.Text, nullable=False, default="{}")        # JSON schedule spec
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    catch_up = db.Column(db.Boolean, nullable=False, default=True)
    created_by = db.Column(db.String(64), nullable=True, default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(
        db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    last_run = db.Column(db.DateTime, nullable=True)
    last_status = db.Column(db.String(32), nullable=True, default="")
    next_run = db.Column(db.DateTime, nullable=True, index=True)
    # DB-claim lease replacing the desktop's in-process lock so exactly one
    # process (the sidecar) fires a given action even across workers.
    running_at = db.Column(db.DateTime, nullable=True)

    @property
    def targets_list(self) -> list:
        try:
            v = json.loads(self.targets or "[]")
            return v if isinstance(v, list) else []
        except (ValueError, TypeError):
            return []

    @property
    def params_dict(self) -> dict[str, Any]:
        try:
            v = json.loads(self.params or "{}")
            return v if isinstance(v, dict) else {}
        except (ValueError, TypeError):
            return {}

    @property
    def schedule_dict(self) -> dict[str, Any]:
        try:
            v = json.loads(self.schedule or "{}")
            return v if isinstance(v, dict) else {}
        except (ValueError, TypeError):
            return {}

    def __repr__(self) -> str:
        return f"<ScheduledAction {self.name!r} {self.action} {self.schedule_kind}>"


class ScheduledActionRun(db.Model):
    __tablename__ = "scheduled_action_run"

    id = db.Column(db.Integer, primary_key=True)
    action_id = db.Column(
        db.Integer, db.ForeignKey("scheduled_action.id", ondelete="CASCADE"),
        nullable=False, index=True)
    started_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    finished_at = db.Column(db.DateTime, nullable=True)
    status = db.Column(db.String(32), nullable=False, default="running")  # running|ok|failed|skipped
    trigger = db.Column(db.String(16), nullable=False, default="schedule")  # schedule|manual
    summary = db.Column(db.Text, nullable=True, default="")
    log = db.Column(db.Text, nullable=True, default="")

    def __repr__(self) -> str:
        return f"<ScheduledActionRun a={self.action_id} {self.status}>"


class FleetJob(db.Model):
    """One device address that waits to be read, or is being read, by one of the two
    servers of a High performance installation (services/fleet_queue.py)."""
    __tablename__ = "fleet_job"

    id = db.Column(db.Integer, primary_key=True)
    job = db.Column(db.Text, nullable=False)
    node = db.Column(db.String(128))
    beat = db.Column(db.DateTime(timezone=True))
    result = db.Column(db.LargeBinary)


class ScheduledActionTarget(db.Model):
    """One row per (run, appliance) — the per-device progress of a multi-target
    fire, written AS IT HAPPENS.

    ``ScheduledActionRun.log`` already held the per-device outcome, as text
    lines built in memory and committed ONCE in the finally block. For the
    hourly one-box sweeps that was fine. For the thing this product was just
    taught to do — one change request upgrading sixty appliances, sequentially,
    inside a four-hour window — it fails twice over:

    * **Nothing is observable while it runs.** The console can only say
      ``running``. Which box is being upgraded, how many are done, whether the
      third one failed forty minutes ago: none of it exists anywhere until the
      last device returns. An operator watching a window they are accountable
      for has to guess, and the honest answer to "how far along is it?" was a
      shrug.
    * **A crash loses the whole record.** Kill the worker at device 50 of 60
      and the log was never written: fifty appliances were changed and the
      product has no record of which. The one moment the log matters most is
      the one moment it is guaranteed to be missing.

    So the row is INSERTed as ``running`` before the device is touched and
    UPDATEd the moment it returns, each with its own commit. Cheap (one small
    row per device), durable, and it makes the progress panel a read rather
    than an inference.

    Written best-effort by contract: a failure to record progress must never
    abort a change that is already touching production hardware. Bookkeeping
    does not get a veto over the work.
    """
    __tablename__ = "scheduled_action_target"
    __table_args__ = (
        db.UniqueConstraint("run_id", "appliance_id", name="uq_run_target"),
    )

    id = db.Column(db.Integer, primary_key=True)
    run_id = db.Column(
        db.Integer, db.ForeignKey("scheduled_action_run.id", ondelete="CASCADE"),
        nullable=False, index=True)
    # Nullable: a no-target action (needs_targets False) fires once against no
    # appliance, and that fire still deserves a progress row.
    appliance_id = db.Column(db.Integer, nullable=True, index=True)
    # Denormalised on purpose. A device deleted after the window still has to
    # appear by NAME in the record of what was changed that night — resolving
    # the id later would render the row as a blank.
    appliance = db.Column(db.String(128), nullable=False, default="")
    seq = db.Column(db.Integer, nullable=False, default=0)
    total = db.Column(db.Integer, nullable=False, default=0)
    status = db.Column(db.String(16), nullable=False, default="running")  # running|ok|failed
    summary = db.Column(db.Text, nullable=True, default="")
    started_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    finished_at = db.Column(db.DateTime, nullable=True)

    @property
    def elapsed_ms(self):
        """Wall time on this device, or ``None`` while it is still running.

        None, never 0: a device still being upgraded has no duration yet, and
        printing a zero there is a measurement nobody took."""
        if self.finished_at is None or self.started_at is None:
            return None
        return int((self.finished_at - self.started_at).total_seconds() * 1000)

    def __repr__(self) -> str:
        return f"<ScheduledActionTarget run={self.run_id} {self.appliance} {self.status}>"


# ---------------------------------------------------------------------------
# ChangeRequest — maintenance-window approval gating risky (upgrade) actions.
# Approving + scheduling a CR creates a one-shot ScheduledAction bound back via
# ``scheduled_action_id``; the upgrade executor refuses to run outside the window.
# ---------------------------------------------------------------------------

class ChangeRequest(db.Model):
    __tablename__ = "change_request"

    # draft -> approved -> scheduled -> in_progress -> completed|failed (or cancelled)
    STATUSES = ("draft", "approved", "scheduled", "in_progress", "completed", "failed", "cancelled")
    TERMINAL = ("completed", "failed", "cancelled")

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False, default="")
    reason = db.Column(db.Text, nullable=True, default="")
    status = db.Column(db.String(16), nullable=False, default="draft")
    action = db.Column(db.String(64), nullable=False, default="upgrade")
    params = db.Column(db.Text, nullable=False, default="{}")
    device_ids = db.Column(db.Text, nullable=False, default="[]")
    policies = db.Column(db.Text, nullable=False, default="[]")
    window_start = db.Column(db.DateTime, nullable=True)
    window_end = db.Column(db.DateTime, nullable=True)
    risk = db.Column(db.String(16), nullable=False, default="medium")  # low|medium|high
    rollback = db.Column(db.Text, nullable=True, default="")
    requested_by = db.Column(db.String(64), nullable=True, default="")
    approved_by = db.Column(db.String(64), nullable=True, default="")
    approved_at = db.Column(db.DateTime, nullable=True)
    notify_status = db.Column(db.String(16), nullable=False, default="none")  # none|drafted|sent
    notify_log = db.Column(db.Text, nullable=True, default="")
    # End-of-window notification, kept SEPARATE from notify_status (which tracks
    # the PRE-window warning): "we told them it is scheduled" and "we told them
    # it is done" are different facts and one field cannot carry both.
    # final_notified_at is NULLABLE with no default, so every CR that predates
    # the feature reads as "never notified" instead of a fabricated timestamp.
    notify_to = db.Column(db.Text, nullable=True, default="")
    final_notified_at = db.Column(db.DateTime, nullable=True)
    scheduled_action_id = db.Column(db.Integer, nullable=True)
    result_summary = db.Column(db.Text, nullable=True, default="")
    # --- cross-system orchestration (NetBox window + external CRQ) ------
    # approval_mode 'external' makes this CR fail-closed: it is runnable
    # only once an external approver stamped external_approved_at. The
    # default stays 'manual' so every pre-existing CR keeps behaving
    # exactly as it did - a migration must not retroactively gate work
    # nobody bound to a CRM.
    approval_mode = db.Column(db.String(16), nullable=False, default="manual")
    external_approved_at = db.Column(db.DateTime, nullable=True)
    external_approved_by = db.Column(db.String(64), nullable=True, default="")
    crq_ref = db.Column(db.String(128), nullable=True, default="")
    crq_url = db.Column(db.String(512), nullable=True, default="")
    # mw_state distinguishes 'we never asked NetBox' (none) from 'we asked
    # and it failed' (error). Collapsing them would let a silent
    # integration outage read as a deliberate decision not to use one.
    mw_ref = db.Column(db.String(512), nullable=True, default="")
    mw_state = db.Column(db.String(16), nullable=False, default="none")
    integration_log = db.Column(db.Text, nullable=True, default="")
    # --- wave membership (a batched rollout: one wave = one change) ------
    # A ninety-appliance rollout is not one window, and it is not ninety
    # unrelated changes either: it is an ordered set of waves, each with its
    # own window and its own approval, deliberately sequenced so the
    # non-production boxes go first. These three columns are what make that
    # set a THING rather than a naming convention — "wave 2 of 5" living only
    # in the title is prose, and prose cannot answer "did wave 1 land?".
    # NULL/0 means "not part of a batched rollout", which is what every change
    # raised before this existed genuinely was.
    wave_group = db.Column(db.String(40), nullable=True, default="", index=True)
    wave_index = db.Column(db.Integer, nullable=True)
    wave_total = db.Column(db.Integer, nullable=True)
    # --- formal change document (CR-YYYY-NNNN, DE/EN) -------------------
    # ``ref`` is the human change id printed on the document and quoted in
    # tickets. It is stamped ONCE at creation and never recomputed: deriving
    # it from the row id at print time would silently renumber every past
    # document the day the id sequence is reseeded from a restore.
    ref = db.Column(db.String(32), nullable=True, default="")
    owner = db.Column(db.String(64), nullable=True, default="")
    doc_lang = db.Column(db.String(8), nullable=False, default="en")
    # --- frozen evidence ------------------------------------------------
    # policies (above) holds the affected-service inventory as it was WHEN THE
    # CHANGE WAS RAISED; inventory_at says when that photograph was taken and
    # prep_id points at the pre-upgrade run that justified the change. A
    # document that re-read the devices at print time would describe a fleet
    # the approver never saw.
    inventory_at = db.Column(db.DateTime, nullable=True)
    prep_id = db.Column(db.Integer, nullable=True)
    # The change-type PROSE as it read when this change was approved, per
    # document language. The wording of a change type is editable
    # (Administration -> Change Types); without this snapshot, correcting a
    # paragraph today would silently rewrite every document already signed,
    # and a reprint would differ from the paper in the file with nothing
    # saying so. NULL on a draft and on every CR that predates the feature:
    # those render from the live wording, which is the only wording they have
    # ever had.
    doc_profile = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(
        db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    @property
    def doc_profile_dict(self) -> dict:
        """``{lang: {field: text}}`` frozen at approval, or ``{}``."""
        try:
            v = json.loads(self.doc_profile or "{}")
            return v if isinstance(v, dict) else {}
        except (ValueError, TypeError):
            return {}

    @property
    def device_ids_list(self) -> list:
        try:
            v = json.loads(self.device_ids or "[]")
            return v if isinstance(v, list) else []
        except (ValueError, TypeError):
            return []

    @property
    def params_dict(self) -> dict[str, Any]:
        try:
            v = json.loads(self.params or "{}")
            return v if isinstance(v, dict) else {}
        except (ValueError, TypeError):
            return {}

    def __repr__(self) -> str:
        return f"<ChangeRequest {self.title!r} {self.status}>"


class UpgradePrep(db.Model):
    """A persisted pre-upgrade run — the evidence a change request rests on.

    Until this table existed the pre-flight was a fire-and-forget REST call:
    ``upgrade.prepare()`` ran, its result was painted into the browser, and it
    was gone the moment the tab closed. That made the chain the operator
    actually wants — *pre-upgrade passed, therefore raise the change* —
    impossible to build, because by the time somebody filled in the change
    form there was nothing left to attach.

    Deliberately append-only: a re-run creates a NEW row rather than editing
    the last one. The prerequisites section of an approved change document
    cites a specific run, and a run that can be overwritten in place is not
    evidence.
    """
    __tablename__ = "upgrade_prep"

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(
        db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
        nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    created_by = db.Column(db.String(64), nullable=True, default="")
    firmware = db.Column(db.String(64), nullable=True, default="")
    #: The version this pre-flight was run TOWARDS. ``firmware`` above is the
    #: version the box was RUNNING; the two are different facts and a window
    #: has both. Until this column existed only the first was recorded, so the
    #: evidence a change request rests on could not say which upgrade it was
    #: evidence FOR -- the same green run "proved" 7.6.4 -> 7.6.8 and
    #: 7.6.4 -> 8.0.5, which are not the same move and do not have the same
    #: release notes.
    #:
    #: NULLABLE with NO default and NO backfill. A run recorded before this
    #: column exists was taken without anybody declaring a destination, and
    #: writing one in now -- even "" -- would put a claim on evidence that was
    #: never made. Readers MUST render NULL as "not declared", never as a
    #: version.
    target_version = db.Column(db.String(32), nullable=True)
    # ok is the OVERALL verdict, computed once at write time from the sections
    # that ran. Recomputing it on read would let a later change to the scoring
    # rule silently re-grade a run somebody already approved a change against.
    ok = db.Column(db.Boolean, nullable=False, default=False)
    summary = db.Column(db.String(255), nullable=True, default="")
    result = db.Column(db.Text, nullable=False, default="{}")      # prepare() dict
    inventory = db.Column(db.Text, nullable=False, default="[]")   # affected SPO/VS
    cr_id = db.Column(db.Integer, nullable=True)                   # raised change, if any

    @property
    def result_dict(self) -> dict[str, Any]:
        try:
            v = json.loads(self.result or "{}")
            return v if isinstance(v, dict) else {}
        except (ValueError, TypeError):
            return {}

    @property
    def inventory_list(self) -> list:
        try:
            v = json.loads(self.inventory or "[]")
            return v if isinstance(v, list) else []
        except (ValueError, TypeError):
            return []

    def __repr__(self) -> str:
        return f"<UpgradePrep {self.id} appliance={self.appliance_id} ok={self.ok}>"


class CrPrep(db.Model):
    """Bridge — which pre-upgrade runs one change request rests on.

    ``ChangeRequest.prep_id`` / ``UpgradePrep.cr_id`` were a ONE-to-one link,
    and views.change_requests refused any run whose appliance was not among the
    change's devices — in practice, one run per change. A change covering
    twenty appliances could therefore carry the evidence of ONE of them, and an
    approver reading "the pre-upgrade passed" was told the truth about a single
    box and nothing at all about the other nineteen. That is not an incomplete
    document, it is a misleading one.

    The scalar columns are KEPT and keep pointing at the FIRST run bound, so
    every reader written before this table — the change document, the detail
    page, prep_store.bind_change_request — works unchanged. This table is the
    authority; the scalars are a compatibility shim, not a second source.

    UNIQUE(cr_id, prep_id): binding the same run twice is a double count in the
    consolidated customer-impact export, not a second piece of evidence.
    """
    __tablename__ = "cr_preps"
    __table_args__ = (
        db.UniqueConstraint("cr_id", "prep_id", name="uq_cr_prep"),
    )

    id = db.Column(db.Integer, primary_key=True)
    cr_id = db.Column(
        db.Integer, db.ForeignKey("change_request.id", ondelete="CASCADE"),
        nullable=False, index=True)
    prep_id = db.Column(
        db.Integer, db.ForeignKey("upgrade_prep.id", ondelete="CASCADE"),
        nullable=False, index=True)
    # Denormalised so the change page can say WHICH DEVICE each piece of
    # evidence covers without loading every prep row to find out.
    appliance_id = db.Column(db.Integer, nullable=True, index=True)
    bound_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    def __repr__(self) -> str:
        return f"<CrPrep cr={self.cr_id} prep={self.prep_id}>"


class ChangeRequestEvent(db.Model):
    __tablename__ = "change_request_event"

    id = db.Column(db.Integer, primary_key=True)
    cr_id = db.Column(
        db.Integer, db.ForeignKey("change_request.id", ondelete="CASCADE"),
        nullable=False, index=True)
    ts = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    kind = db.Column(db.String(32), nullable=False, default="")
    by = db.Column(db.String(64), nullable=True, default="")
    detail = db.Column(db.Text, nullable=True, default="")

    def __repr__(self) -> str:
        return f"<ChangeRequestEvent cr={self.cr_id} {self.kind}>"


# ---------------------------------------------------------------------------
# WppException — desired-state WAF / signature carve-outs authored here.
# A Web Protection Profile is usually SHARED by several Server Policies, so an
# exception on it applies to every policy that binds it and FortiWeb has no
# record of which policy a carve-out was authored for. This records that intent
# (which policies it belongs to lives in wpp_exception_policies). NEVER secrets;
# the device stays the source of truth. Web port of the desktop store v7/v8.
# ---------------------------------------------------------------------------

class WppException(db.Model):
    __tablename__ = "wpp_exceptions"

    CAT_EXCEPTION = "exception"     # a WAF carve-out (HTTP-constraints, geo, …)
    CAT_SIGNATURE = "signature"     # a signature customisation (per-id exception…)

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(
        db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
        nullable=True, index=True)
    wpp_mkey = db.Column(db.String(128), nullable=False, default="")
    category = db.Column(db.String(16), nullable=False,
                         default=CAT_EXCEPTION, index=True)
    exc_type = db.Column(db.String(64), nullable=False, default="")  # spec/form key
    name = db.Column(db.String(128), nullable=True, default="")
    payload = db.Column(db.Text, nullable=False, default="{}")       # FortiWeb-shaped entry
    reason = db.Column(db.Text, nullable=True, default="")
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    # Lifecycle flags (rule 1): set when the bound Server Policy was deleted or
    # re-bound to another WPP after this carve-out was authored. Never silently
    # deleted — the operator resolves it on the Exceptions page.
    stale = db.Column(db.Boolean, nullable=False, default=False)
    stale_reason = db.Column(db.Text, nullable=True, default="")
    author = db.Column(db.String(64), nullable=True, default="")
    # Stable identity, minted on first versioned write (models_exceptions).
    # NULLABLE with NO BACKFILL: a carve-out authored before the versioner
    # existed genuinely has no history, and stamping one on at boot would
    # date thirteen records to the day the feature shipped.
    lineage = db.Column(db.String(40), nullable=True, index=True)
    # The fleet-level intent this placement realises (exception_library.uid).
    # NULL = a local carve-out nobody has promoted to the library — which is
    # what every row authored before the library existed truly is.
    library_uid = db.Column(db.String(40), nullable=True, index=True)
    # The build + REST API the payload was authored against
    # (services.exception_compat). '' = authored before stamps existed; a
    # placement copied to another scope keeps the SOURCE build.
    source_firmware = db.Column(db.String(32), nullable=True, default="")
    api_version = db.Column(db.String(16), nullable=True, default="")
    # The day somebody must say whether it is still needed
    # (services/exception_review). NULL = never given one.
    review_on = db.Column(db.Date, nullable=True)
    review_note = db.Column(db.Text, nullable=True, default="")   # why it was kept last time
    review_notified = db.Column(db.Date, nullable=True)           # the review_on already announced
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(
        db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    policies = db.relationship(
        "WppExceptionPolicy", backref="exception",
        cascade="all, delete-orphan", lazy="selectin")

    @property
    def payload_dict(self) -> dict[str, Any]:
        try:
            d = json.loads(self.payload or "{}")
            return d if isinstance(d, dict) else {}
        except (ValueError, TypeError):
            return {}

    @property
    def policy_names(self) -> list[str]:
        return sorted(p.server_policy for p in (self.policies or []) if p.server_policy)

    def __repr__(self) -> str:
        return f"<WppException {self.category}/{self.exc_type} wpp={self.wpp_mkey}>"


class WppExceptionPolicy(db.Model):
    """Junction: one carve-out → one Server Policy it is authored for (a carve-out
    may bind to several policies — the relationship FortiWeb itself can't record)."""

    __tablename__ = "wpp_exception_policies"
    __table_args__ = (
        db.UniqueConstraint("exception_id", "server_policy", name="uq_wpp_exc_policy"),
    )

    id = db.Column(db.Integer, primary_key=True)
    exception_id = db.Column(
        db.Integer, db.ForeignKey("wpp_exceptions.id", ondelete="CASCADE"),
        nullable=False, index=True)
    server_policy = db.Column(db.String(128), nullable=False, default="")

    def __repr__(self) -> str:
        return f"<WppExceptionPolicy exc={self.exception_id} pol={self.server_policy}>"


# ---------------------------------------------------------------------------
# ManagedCertificate — the Certificate Manager's source of truth.
#
# One row per certificate the manager generated / manages for a FortiWeb. The
# PRIVATE KEY is stored Fernet-encrypted (``private_key_enc``) exactly like an
# appliance password — it never lives in plaintext or in git — so a cert can be
# re-deployed / rotated without regenerating. Everything else (CSR, public cert
# PEM, subject, SANs, the ADCS request id needed for revoke, issue/expiry dates,
# where it is bound) is documentation the inventory + automation read. NEVER a
# device secret beyond the key it wraps.
# ---------------------------------------------------------------------------

class ManagedCertificate(db.Model):
    __tablename__ = "managed_certificate"

    # awaiting_signature -> CSR generated here, waiting for another CA to sign it
    # pending  -> generated + signed + deployed, not yet bound to any policy
    # staged   -> a renewal: on the device, waiting for its swap date
    # active   -> currently the bound/live cert
    # superseded -> a newer cert replaced it (old one kept for the window)
    # revoked  -> revoked at the CA
    # (Nearness to expiry is not a status: the list shows days left, coloured.
    # Leaving SATOM is not a status either: ``archived_at`` hides the row and
    # purges the key, the status it had stays for the record.)
    STATUSES = ("awaiting_signature", "pending", "staged", "active",
                "superseded", "revoked")
    CLASSES = ("server", "clientserver", "client")
    # signer   -> signed by the CA configured in Settings (SATOM can renew/revoke)
    # external -> CSR generated here, signed by another CA instance by hand
    # imported -> certificate AND key were made outside SATOM
    ORIGINS = ("signer", "external", "imported")

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(128), nullable=False, default="")   # name on the FortiWeb
    appliance_id = db.Column(
        db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
        nullable=True, index=True)
    cert_class = db.Column(db.String(16), nullable=False, default="server", index=True)
    subject = db.Column(db.String(512), nullable=True, default="")   # the DN used
    sans_json = db.Column(db.Text, nullable=False, default="[]")     # JSON list of SAN dns/ip
    serial = db.Column(db.String(128), nullable=True, default="")    # issued cert serial
    ca_request_id = db.Column(db.String(128), nullable=True, default="")  # ADCS request id (for revoke)
    issued_at = db.Column(db.DateTime, nullable=True)
    expires_at = db.Column(db.DateTime, nullable=True, index=True)
    status = db.Column(db.String(32), nullable=False, default="pending", index=True)
    cert_pem = db.Column(db.Text, nullable=True, default="")         # public cert (safe)
    csr_pem = db.Column(db.Text, nullable=True, default="")          # the CSR (safe)
    private_key_enc = db.Column(db.Text, nullable=True, default="")  # Fernet-encrypted PEM
    bound_policies_json = db.Column(db.Text, nullable=False, default="[]")  # server policies using it
    supersedes_id = db.Column(db.Integer, nullable=True)             # old cert this one replaces
    superseded_at = db.Column(db.DateTime, nullable=True)  # when THIS cert became superseded
    revoked_at = db.Column(db.DateTime, nullable=True)     # when THIS cert was revoked
    # --- where it came from + its own rotation windows (2026-10-15) --------
    # Windows are NULLABLE: NULL = "use the class / lifecycle-policy default",
    # which is what every row created before these columns truly is.
    origin = db.Column(db.String(16), nullable=False, default="signer")
    #: The certificate provider that issued it (``services.cert_providers``):
    #: a renewal and a revoke go back to the same one. "" = before providers.
    provider = db.Column(db.String(64), nullable=True, default="")
    key_origin = db.Column(db.String(16), nullable=False, default="satom")  # satom|external
    auto_renew = db.Column(db.Boolean, nullable=False, default=True)
    renew_before_days = db.Column(db.Integer, nullable=True)  # renew N days before expiry
    swap_after_days = db.Column(db.Integer, nullable=True)    # swap N days after the renewal
    remove_after_days = db.Column(db.Integer, nullable=True)  # off the device N days after the swap
    retain_days = db.Column(db.Integer, nullable=True)        # kept in SATOM N days after removal
    revoke_superseded = db.Column(db.Boolean, nullable=True)  # revoke when it leaves the device
    swap_due_at = db.Column(db.DateTime, nullable=True)       # staged: when the swap runs
    swapped_at = db.Column(db.DateTime, nullable=True)        # when THIS cert took the bindings
    removed_at = db.Column(db.DateTime, nullable=True)        # when it left the device
    archived_at = db.Column(db.DateTime, nullable=True)       # when the key left SATOM
    created_by = db.Column(db.String(64), nullable=True, default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(
        db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    events = db.relationship(
        "ManagedCertificateEvent", backref="certificate",
        cascade="all, delete-orphan", lazy="selectin",
        order_by="ManagedCertificateEvent.ts.desc()")

    # -- encrypted private key (mirror of Appliance.password) -------------
    @property
    def private_key(self) -> str:
        if not self.private_key_enc:
            return ""
        return _fernet().decrypt(self.private_key_enc.encode()).decode()

    @private_key.setter
    def private_key(self, pem: str) -> None:
        self.private_key_enc = (
            _fernet().encrypt((pem or "").encode()).decode() if pem else "")

    @property
    def has_private_key(self) -> bool:
        return bool(self.private_key_enc)

    # -- JSON helpers -----------------------------------------------------
    @property
    def sans(self) -> list[str]:
        try:
            v = json.loads(self.sans_json or "[]")
            return [str(x) for x in v] if isinstance(v, list) else []
        except (ValueError, TypeError):
            return []

    @sans.setter
    def sans(self, values) -> None:
        self.sans_json = json.dumps([str(v).strip() for v in (values or []) if str(v).strip()])

    @property
    def bound_policies(self) -> list[str]:
        try:
            v = json.loads(self.bound_policies_json or "[]")
            return [str(x) for x in v] if isinstance(v, list) else []
        except (ValueError, TypeError):
            return []

    @bound_policies.setter
    def bound_policies(self, values) -> None:
        self.bound_policies_json = json.dumps(
            sorted({str(v).strip() for v in (values or []) if str(v).strip()}))

    @property
    def days_left(self):
        """Whole days until expiry (may be negative). ``None`` if unknown."""
        if not self.expires_at:
            return None
        return (self.expires_at - datetime.utcnow()).days

    @property
    def is_bound(self) -> bool:
        return bool(self.bound_policies)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "appliance_id": self.appliance_id,
            "cert_class": self.cert_class,
            "subject": self.subject,
            "sans": self.sans,
            "serial": self.serial,
            "ca_request_id": self.ca_request_id,
            "issued_at": self.issued_at.isoformat() if self.issued_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "status": self.status,
            "days_left": self.days_left,
            "bound_policies": self.bound_policies,
            "has_private_key": self.has_private_key,
            "superseded_at": self.superseded_at.isoformat() if self.superseded_at else None,
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
            "origin": self.origin,
            "key_origin": self.key_origin,
            "auto_renew": self.auto_renew,
            "swap_due_at": self.swap_due_at.isoformat() if self.swap_due_at else None,
            "removed_at": self.removed_at.isoformat() if self.removed_at else None,
            "archived_at": self.archived_at.isoformat() if self.archived_at else None,
        }

    def __repr__(self) -> str:
        return f"<ManagedCertificate {self.name!r} {self.cert_class} {self.status}>"


class CertRevocation(db.Model):
    """The revocation register: one row per revocation SATOM asked for or was
    told about, whatever CA is behind it.

    It outlives the certificate record on purpose (``cert_id`` goes NULL when
    the record is deleted) and copies the identity it needs — serial,
    fingerprint, subject, issuer — so "what did we revoke, when, why and did
    the CA confirm it" stays answerable after the key and the row are gone.

    ``result``: ``revoked`` (the CA's revoke command succeeded), ``failed``
    (it ran and failed), ``manual_pending`` (no revoke command for that CA, or
    the CA is not the configured one — someone must revoke it there) and
    ``manual_done`` (an operator confirmed it was revoked at the CA)."""

    __tablename__ = "cert_revocation"

    RESULTS = ("revoked", "failed", "manual_pending", "manual_done")
    # RFC 5280 CRLReason names the register accepts.
    REASONS = ("unspecified", "keyCompromise", "cACompromise",
               "affiliationChanged", "superseded", "cessationOfOperation",
               "certificateHold", "privilegeWithdrawn")

    id = db.Column(db.Integer, primary_key=True)
    cert_id = db.Column(
        db.Integer, db.ForeignKey("managed_certificate.id", ondelete="SET NULL"),
        nullable=True, index=True)
    cert_name = db.Column(db.String(128), nullable=False, default="")
    serial = db.Column(db.String(128), nullable=True, default="")
    fingerprint_sha256 = db.Column(db.String(128), nullable=True, default="")
    subject = db.Column(db.String(512), nullable=True, default="")
    issuer = db.Column(db.String(512), nullable=True, default="")
    ca_label = db.Column(db.String(256), nullable=True, default="")  # which CA was asked
    reason = db.Column(db.String(32), nullable=False, default="unspecified")
    result = db.Column(db.String(16), nullable=False, default="manual_pending", index=True)
    detail = db.Column(db.Text, nullable=True, default="")
    requested_by = db.Column(db.String(64), nullable=True, default="")
    requested_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    confirmed_by = db.Column(db.String(64), nullable=True, default="")
    confirmed_at = db.Column(db.DateTime, nullable=True)

    def __repr__(self) -> str:
        return f"<CertRevocation {self.cert_name!r} {self.reason} {self.result}>"


class ManagedCertificateEvent(db.Model):
    """Timeline entry for a managed certificate (generate / sign / deploy / swap /
    revoke / renew), so the whole lifecycle is auditable per cert."""

    __tablename__ = "managed_certificate_event"

    id = db.Column(db.Integer, primary_key=True)
    cert_id = db.Column(
        db.Integer, db.ForeignKey("managed_certificate.id", ondelete="CASCADE"),
        nullable=False, index=True)
    ts = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    kind = db.Column(db.String(32), nullable=False, default="")   # generate|sign|deploy|swap|revoke|renew|error
    ok = db.Column(db.Boolean, nullable=False, default=True)
    by = db.Column(db.String(64), nullable=True, default="")
    detail = db.Column(db.Text, nullable=True, default="")

    def __repr__(self) -> str:
        return f"<ManagedCertificateEvent cert={self.cert_id} {self.kind} ok={self.ok}>"


class DeviceCertificate(db.Model):
    """Cached inventory of certificates that live ON a FortiWeb (not ADCS-managed).

    A live REST sweep only exposes name/type/status/comment; the X.509 detail
    (validity, issuer, SANs, fingerprint) and the per-policy bindings are read
    over SSH/REST by a scan and PERSISTED here, so the Certificate Manager table
    can show expiry / days-left / SANs without a slow fleet sweep on every page
    load. Refreshed by the ``cert_scan`` scheduled action and the manual "Scan
    devices" button. One row per (appliance, store, name)."""

    __tablename__ = "device_certificate"
    __table_args__ = (
        db.UniqueConstraint("appliance_id", "store", "name",
                            name="uq_device_cert_appliance_store_name"),
    )

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(
        db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
        nullable=False, index=True)
    store = db.Column(db.String(32), nullable=False, default="Local", index=True)
    name = db.Column(db.String(128), nullable=False, default="", index=True)

    # cmdb summary fields (cheap REST read)
    cert_type = db.Column(db.String(32), nullable=True, default="")
    status = db.Column(db.String(32), nullable=True, default="")
    comment = db.Column(db.String(512), nullable=True, default="")

    # decoded X.509 detail (SSH CLI / stored PEM / TLS probe)
    cn = db.Column(db.String(256), nullable=True, default="")
    issuer_cn = db.Column(db.String(256), nullable=True, default="")
    serial = db.Column(db.String(128), nullable=True, default="")
    sig_algo = db.Column(db.String(32), nullable=True, default="")
    key_type = db.Column(db.String(32), nullable=True, default="")
    not_before = db.Column(db.DateTime, nullable=True)
    not_after = db.Column(db.DateTime, nullable=True, index=True)
    sans_json = db.Column(db.Text, nullable=False, default="[]")
    fingerprint_sha256 = db.Column(db.String(128), nullable=True, default="")

    bindings_json = db.Column(db.Text, nullable=False, default="[]")
    detail_source = db.Column(db.String(16), nullable=True, default="")  # ssh|pem|tls
    scanned_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False,
                           index=True)

    @property
    def sans(self) -> list[str]:
        try:
            v = json.loads(self.sans_json or "[]")
            return [str(x) for x in v] if isinstance(v, list) else []
        except (ValueError, TypeError):
            return []

    @sans.setter
    def sans(self, values) -> None:
        self.sans_json = json.dumps(
            [str(v).strip() for v in (values or []) if str(v).strip()])

    @property
    def bindings(self) -> list[str]:
        try:
            v = json.loads(self.bindings_json or "[]")
            return [str(x) for x in v] if isinstance(v, list) else []
        except (ValueError, TypeError):
            return []

    @bindings.setter
    def bindings(self, values) -> None:
        self.bindings_json = json.dumps(
            sorted({str(v).strip() for v in (values or []) if str(v).strip()}))

    @property
    def days_left(self):
        if not self.not_after:
            return None
        return (self.not_after - datetime.utcnow()).days

    @property
    def has_detail(self) -> bool:
        return bool(self.cn or self.not_after or self.sans)

    def apply_detail(self, detail: dict, source: str = "") -> None:
        """Merge a cert_probe detail dict (SSH/PEM/TLS) onto this row."""
        if not detail:
            return
        self.cn = detail.get("cn") or self.cn
        self.issuer_cn = detail.get("issuer_cn") or self.issuer_cn
        self.serial = detail.get("serial") or self.serial
        self.sig_algo = detail.get("sig_algo") or self.sig_algo
        self.key_type = detail.get("key_type") or self.key_type
        self.not_before = detail.get("not_before") or self.not_before
        self.not_after = detail.get("not_after") or self.not_after
        if detail.get("sans"):
            self.sans = detail["sans"]
        self.fingerprint_sha256 = (
            detail.get("fingerprint_sha256") or self.fingerprint_sha256)
        if source:
            self.detail_source = source

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "appliance_id": self.appliance_id,
            "store": self.store, "name": self.name,
            "cert_type": self.cert_type, "status": self.status,
            "comment": self.comment, "cn": self.cn, "issuer_cn": self.issuer_cn,
            "serial": self.serial, "sig_algo": self.sig_algo,
            "key_type": self.key_type,
            "not_before": self.not_before.isoformat() if self.not_before else None,
            "not_after": self.not_after.isoformat() if self.not_after else None,
            "days_left": self.days_left, "sans": self.sans,
            "fingerprint_sha256": self.fingerprint_sha256,
            "bindings": self.bindings, "detail_source": self.detail_source,
            "scanned_at": self.scanned_at.isoformat() if self.scanned_at else None,
        }

    def __repr__(self) -> str:
        return f"<DeviceCertificate {self.name!r}@{self.appliance_id} {self.store}>"


# ---------------------------------------------------------------------------
# CapacityLimit — per-(firmware, model) maximum object counts + operational cap
# ---------------------------------------------------------------------------

class CapacityLimit(db.Model):
    """A capacity guardrail for one object type on one FortiWeb model/firmware.

    ``hard_max`` is Fortinet's published ceiling for that (firmware major, model)
    — the number from Appendix B / the model datasheet. It is the ABSOLUTE limit
    the box will accept; the admin enters/confirms it (the fleet is unlicensed
    VMs that can't self-report a SKU). ``operational_cap`` is the admin's OWN
    lower limit (the "room to spare" buffer) that automations honour BEFORE
    hitting the hardware ceiling — it may be NULL (=> effective cap = hard_max)
    and is validated <= hard_max (never above; going above just makes the box
    reject creates).

    ``object_type`` is a logical token from ``services.capacity.OBJECT_TYPES``
    (server_policy / web_protection_profile / certificate / sni / ...), not a raw
    registry name, so the catalog is stable and extensible. One row per
    (product, firmware_major, model, object_type). Seeded insert-only from
    ``capacity_seed.json``; admin edits always win (like RegistryEndpoint).
    """

    __tablename__ = "capacity_limits"
    __table_args__ = (
        db.UniqueConstraint("product", "firmware_major", "model", "object_type",
                            name="uq_capacity_limit_key"),
    )

    id = db.Column(db.Integer, primary_key=True)
    product = db.Column(db.String(32), nullable=False, default="fortiweb", index=True)
    firmware_major = db.Column(db.String(16), nullable=False, index=True)
    model = db.Column(db.String(128), nullable=False, index=True)
    object_type = db.Column(db.String(64), nullable=False)
    hard_max = db.Column(db.Integer, nullable=True)
    operational_cap = db.Column(db.Integer, nullable=True)
    cap_percent = db.Column(db.Float, nullable=True)   # admin cap as % of hard_max
    source = db.Column(db.String(32), nullable=True, default="")
    updated_by = db.Column(db.String(64), nullable=True)
    updated_at = db.Column(
        db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False
    )

    @property
    def effective_cap(self) -> int | None:
        """The number automations must respect: the lower of the two, ignoring
        an operational cap that (illegally) exceeds the hard max."""
        vals = [v for v in (self.hard_max, self.operational_cap) if v is not None]
        if self.cap_percent is not None and self.hard_max is not None:
            try:
                p = float(self.cap_percent)
                if 0 < p <= 100:
                    vals.append(int(self.hard_max * p / 100.0))
            except (TypeError, ValueError):
                pass
        return min(vals) if vals else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "product": self.product,
            "firmware_major": self.firmware_major, "model": self.model,
            "object_type": self.object_type, "hard_max": self.hard_max,
            "operational_cap": self.operational_cap,
            "cap_percent": self.cap_percent,
            "effective_cap": self.effective_cap, "source": self.source,
            "updated_by": self.updated_by,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

    def __repr__(self) -> str:
        return (f"<CapacityLimit {self.product}/{self.firmware_major}/{self.model}"
                f"/{self.object_type} max={self.hard_max} cap={self.operational_cap}>")


class DeviceHardware(db.Model):
    """Hardware inventory of one appliance, captured over SSH (works even when
    the REST API is license-locked — see services.hardware). One row per
    appliance, upserted by scan_appliance; raw command output kept for
    debugging. Consumed by the Monitoring dashboard and the Architecture map."""

    __tablename__ = "device_hardware"

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(db.Integer,
                             db.ForeignKey("appliances.id", ondelete="CASCADE"),
                             nullable=False, unique=True, index=True)
    cpu_count = db.Column(db.Integer, nullable=True)
    cpu_model = db.Column(db.String(128), nullable=True)
    mem_total_mb = db.Column(db.Integer, nullable=True)
    disks_json = db.Column(db.Text, nullable=True)   # [{"name", "size_gb"}]
    raw_json = db.Column(db.Text, nullable=True)     # {command: output}
    source = db.Column(db.String(16), nullable=True, default="ssh")
    updated_at = db.Column(db.DateTime, default=datetime.utcnow,
                           onupdate=datetime.utcnow, nullable=False)

    # The backref makes ``Appliance.hardware`` a relationship the ORM knows
    # about, and without a cascade the ORM's default on delete is to NULL the
    # child's foreign key — into a column declared NOT NULL. So de-registering
    # any appliance that had ever been hardware-scanned raised
    #     NotNullViolation: null value in column "appliance_id"
    # and the delete 500'd, while an appliance that had never been scanned
    # deleted fine. That is why it went unnoticed: it depended on whether a
    # scan had ever run. Found 2026-08-30 removing the DMZ FortiADCs — the two
    # unscanned ones deleted, the scanned one did not.
    #
    # ORM-side cascade only, exactly like ``interfaces`` above and for the
    # reason stated there: ``passive_deletes=True`` would hand the job to the
    # ``ON DELETE CASCADE`` on the column, which Postgres honours and SQLite
    # does not — foreign keys are off by default there, so the child row would
    # be silently orphaned in every test and in any SQLite deployment. Letting
    # the ORM issue the DELETE is correct on both.
    appliance = db.relationship(
        "Appliance",
        backref=db.backref("hardware", uselist=False,
                           cascade="all, delete-orphan"))

    @property
    def disks(self) -> list:
        import json as _json
        try:
            return _json.loads(self.disks_json or "[]")
        except Exception:
            return []

    @property
    def disk_total_gb(self) -> float | None:
        total = sum((d.get("size_gb") or 0) for d in self.disks)
        return round(total, 1) if total else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "appliance_id": self.appliance_id, "cpu_count": self.cpu_count,
            "cpu_model": self.cpu_model, "mem_total_mb": self.mem_total_mb,
            "disks": self.disks, "disk_total_gb": self.disk_total_gb,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class DbReport(db.Model):
    """A user-authored report/dashboard over the read-only SQL layer.

    ``definition`` is JSON: {"widgets": [{"title", "sql", "viz", "x", "y",
    "limit", "width"}]}. Queries always execute through
    services.dbintrospect.run_query (SELECT-only, sensitive columns masked),
    so a report can never mutate or leak more than the SQL console can.
    """

    __tablename__ = "db_reports"

    VIZ_KINDS = ("table", "bar", "line", "pie", "stat")

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    definition = db.Column(db.Text, nullable=False, default="{}")
    created_by = db.Column(db.String(64), nullable=False, default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow,
                           onupdate=datetime.utcnow, nullable=False)
    builtin = db.Column(db.Boolean, nullable=False, default=False)

    @property
    def widgets(self) -> list:
        import json as _json
        try:
            data = _json.loads(self.definition or "{}")
        except Exception:
            return []
        w = data.get("widgets")
        return w if isinstance(w, list) else []

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name,
            "description": self.description,
            "widgets": self.widgets, "created_by": self.created_by,
            "builtin": bool(self.builtin),
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

    def __repr__(self) -> str:
        return f"<DbReport {self.id} {self.name!r}>"


# ---------------------------------------------------------------------------
# AppID — the billing + access-control authority (see services.appids)
# ---------------------------------------------------------------------------
class AppId(db.Model):
    """A customer application identifier.

    It is BOTH a billing key (which customer a Server Policy is charged to) and
    the unit an API token can be scoped to. The catalog is fed manually or by an
    ADDITIVE import (file / URL) through a saved column→field mapping; a row that
    vanishes from a feed is flagged ``stale`` — never deleted (that would de-bill
    a client). ``extra_json`` carries the extra columns a source PDF/CSV brings
    beyond the core fields, so the schema doesn't need a column per source field.
    """

    __tablename__ = "app_ids"
    __table_args__ = (
        # AppID is a GLOBAL catalog (spans FortiWeb + FortiADC): unique on the
        # NAME alone; which product a binding touches is decided by the appliance.
        db.UniqueConstraint("app_id", name="uq_appid_key"),
    )

    id = db.Column(db.Integer, primary_key=True)
    app_id = db.Column(db.String(128), nullable=False, index=True)
    product = db.Column(db.String(32), nullable=False, default="global")
    customer = db.Column(db.String(200), nullable=False, default="")
    label = db.Column(db.String(200), nullable=False, default="")
    rate = db.Column(db.String(64), nullable=True, default="")
    extra_json = db.Column(db.Text, nullable=False, default="{}")
    source = db.Column(db.String(16), nullable=False, default="manual")  # manual|import
    active = db.Column(db.Boolean, nullable=False, default=True)
    stale = db.Column(db.Boolean, nullable=False, default=False)
    stale_reason = db.Column(db.Text, nullable=False, default="")
    last_seen = db.Column(db.DateTime, nullable=True)
    created_by = db.Column(db.String(64), nullable=True, default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow,
                           onupdate=datetime.utcnow, nullable=False)

    @property
    def extra_dict(self) -> dict[str, Any]:
        try:
            v = json.loads(self.extra_json or "{}")
            return v if isinstance(v, dict) else {}
        except (ValueError, TypeError):
            return {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "app_id": self.app_id, "product": self.product,
            "customer": self.customer, "label": self.label, "rate": self.rate,
            "extra": self.extra_dict, "source": self.source,
            "active": bool(self.active), "stale": bool(self.stale),
            "stale_reason": self.stale_reason,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }

    def __repr__(self) -> str:
        return f"<AppId {self.app_id!r} product={self.product}>"


class AppIdPolicy(db.Model):
    """Binding of a FortiWeb Server Policy to exactly one :class:`AppId`.

    ``UNIQUE(appliance_id, server_policy)`` is what makes a policy belong to one
    AppID (one customer). This junction — not a policy comment — is the authority
    a token's scope and the billing rollup resolve against."""

    __tablename__ = "app_id_policies"
    __table_args__ = (
        db.UniqueConstraint("appliance_id", "server_policy",
                            name="uq_appidpolicy_policy"),
    )

    id = db.Column(db.Integer, primary_key=True)
    app_id_id = db.Column(
        db.Integer, db.ForeignKey("app_ids.id", ondelete="CASCADE"),
        nullable=False, index=True)
    appliance_id = db.Column(
        db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
        nullable=False, index=True)
    server_policy = db.Column(db.String(256), nullable=False)
    assigned_by = db.Column(db.String(64), nullable=True, default="")
    assigned_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    app = db.relationship("AppId", lazy="joined")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "app_id_id": self.app_id_id,
            "appliance_id": self.appliance_id, "server_policy": self.server_policy,
            "app_id": getattr(self.app, "app_id", None),
            "customer": getattr(self.app, "customer", None),
        }

    def __repr__(self) -> str:
        return f"<AppIdPolicy {self.server_policy!r} -> app={self.app_id_id}>"


# Device-structure cache models (source-of-truth substrate) — import so
# create_all()/Alembic register them.
from . import models_cache  # noqa: E402,F401
from . import models_lineage  # noqa: E402,F401


# ---------------------------------------------------------------------------
# Plugin Sandbox — operator-authored HTML/Jinja/JS views (super-admin only)
# ---------------------------------------------------------------------------
class Plugin(db.Model):
    """A super-admin authored custom view/widget.

    SECURITY MODEL (see services.plugin_sandbox):
      * The Jinja body renders in an ``ImmutableSandboxedEnvironment`` against a
        CURATED, READ-ONLY data API — it can never mutate the DB or reach app
        internals.
      * The rendered document (css + html + js) is served ONLY inside an
        ``<iframe sandbox="allow-scripts">`` WITHOUT ``allow-same-origin`` — an
        opaque origin, so the plugin's JS cannot read the app's cookies, DOM or
        session, and cannot call back to authenticated endpoints.
      * A render failure is caught and shown as an error card — a broken plugin
        never 500s the host app (see ``plugin_sandbox.safe_render``).
    Lifecycle: draft -> testing -> published. Only ``published`` plugins appear
    in the Custom Views nav; ``testing`` is previewable by the author only.
    """

    __tablename__ = "plugins"

    KINDS = ("view", "widget")
    STATUSES = ("draft", "testing", "published")

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    slug = db.Column(db.String(120), unique=True, nullable=False, index=True)
    kind = db.Column(db.String(16), nullable=False, default="view")
    status = db.Column(db.String(16), nullable=False, default="draft")
    icon = db.Column(db.String(32), nullable=False, default="bi-puzzle")
    # Author-supplied source. ``jinja`` is the server-rendered body (sandboxed);
    # css/js are injected verbatim into the isolated iframe document.
    jinja = db.Column(db.Text, nullable=False, default="")
    css = db.Column(db.Text, nullable=False, default="")
    js = db.Column(db.Text, nullable=False, default="")
    # JSON list of curated dataset keys this plugin is allowed to read.
    data_sources = db.Column(db.Text, nullable=False, default="[]")
    # JSON list of author-defined INPUT PARAMETERS (selectors) the consumer of
    # the view fills in; each filters the curated data in the plugin body via
    # ``params.<name>``. Optional by design — an empty selection shows all.
    params = db.Column(db.Text, nullable=False, default="[]")
    created_by = db.Column(db.String(64), nullable=False, default="")
    product = db.Column(db.String(32), nullable=False, default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow,
                           onupdate=datetime.utcnow, nullable=False)
    published_at = db.Column(db.DateTime, nullable=True)
    # Set by Import (plugin_package): the package version and the trusted
    # signer's key id ("" = imported unsigned). NULL = authored here.
    pkg_version = db.Column(db.String(32), nullable=True)
    pkg_signer = db.Column(db.String(64), nullable=True)

    @property
    def datasets(self) -> list:
        try:
            v = json.loads(self.data_sources or "[]")
            return [str(x) for x in v] if isinstance(v, list) else []
        except Exception:
            return []

    @property
    def param_defs(self) -> list:
        """Author-defined input parameters (selectors). List of dicts:
        {name,label,type,options,default,required}. Never raises."""
        try:
            v = json.loads(self.params or "[]")
            return v if isinstance(v, list) else []
        except Exception:
            return []

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "slug": self.slug,
            "kind": self.kind, "status": self.status, "icon": self.icon,
            "datasets": self.datasets, "created_by": self.created_by,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

    def __repr__(self) -> str:
        return f"<Plugin {self.id} {self.slug!r} {self.status}>"


class PluginPublisher(db.Model):
    """A trusted plugin publisher: an Ed25519 public key a super-admin
    registered (Plugin Studio › Trusted publishers), on top of the Vision EBC
    keys pinned in ``plugin_package.TRUSTED_KEYS``.

    A package signed by an ENABLED publisher reads as signed (views and
    widgets land in *testing*) and is checked with the ``builder`` policy; a
    publisher can never make a ``code`` package acceptable
    (``services.plugin_import``). ``key_id`` is the sha256 hex of the raw
    32-byte key, the id ``plugin.sig`` names. ``adom_keys`` (JSON list, NULL =
    every ADOM) limits the ADOMs whose imports trust the key.
    """

    __tablename__ = "plugin_publishers"

    id = db.Column(db.Integer, primary_key=True)
    key_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    label = db.Column(db.String(80), nullable=False)
    public_key = db.Column(db.String(64), nullable=False)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    adom_keys = db.Column(db.Text, nullable=True)
    created_by = db.Column(db.String(64), nullable=False, default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    @property
    def adoms(self) -> list:
        """The ADOM keys the key is limited to; ``[]`` = every ADOM."""
        try:
            v = json.loads(self.adom_keys or "[]")
            return [str(x) for x in v] if isinstance(v, list) else []
        except Exception:
            return []

    def __repr__(self) -> str:
        return f"<PluginPublisher {self.key_id[:12]} {self.label!r}>"


class PluginDataset(db.Model):
    """A dataset an administrator built for plugins (Administrator › Database ›
    Plugin datasets), next to the built-in ones and the device-object ones
    (``services.plugin_datasets``).

    ``spec`` is a Report Builder query (JSON: base, joins, columns, filters,
    order, limit) run through ``services.db_lookup`` -- catalogue-checked
    identifiers, sensitive columns refused, the read-only console role, the
    ADOM scope added by the server. ``key`` is what a plugin declares
    (``admin.<slug>``). ``product`` limits it to one ADOM ('' = every ADOM).
    Only a ``published`` dataset is offered to plugins; a ``pending`` one came
    in with an imported package and waits for an administrator.
    """

    __tablename__ = "plugin_datasets"

    STATUSES = ("draft", "published", "pending")

    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(80), unique=True, nullable=False, index=True)
    label = db.Column(db.String(120), nullable=False, default="")
    description = db.Column(db.Text, nullable=False, default="")
    spec = db.Column(db.Text, nullable=False, default="{}")
    product = db.Column(db.String(32), nullable=False, default="")
    status = db.Column(db.String(16), nullable=False, default="draft")
    source = db.Column(db.String(120), nullable=False, default="")   # "" or the package that brought it
    created_by = db.Column(db.String(64), nullable=False, default="")
    updated_by = db.Column(db.String(64), nullable=False, default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow,
                           nullable=False)

    @property
    def spec_dict(self) -> dict:
        try:
            v = json.loads(self.spec or "{}")
            return v if isinstance(v, dict) else {}
        except Exception:
            return {}

    def __repr__(self) -> str:
        return f"<PluginDataset {self.key} {self.status}>"


# ---------------------------------------------------------------------------
# Lua Script Studio — author / lint / analyze / deploy Lua for FortiWeb/ADC
# ---------------------------------------------------------------------------
class LuaScript(db.Model):
    """A Lua script targeting a FortiWeb or FortiADC scripting object.

    The studio LINTS with ``luac -p`` (parse only, NEVER executes device code),
    STATICALLY ANALYSES what the script does against a curated API dictionary,
    and DEPLOYS through the versioned scripting endpoint (dry-run default). The
    device stays the source of truth; ``analysis`` is the last computed report.
    """

    __tablename__ = "lua_scripts"

    TARGETS = ("fortiweb", "fortiadc")
    STATUSES = ("draft", "tested", "deployed")

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    target = db.Column(db.String(16), nullable=False, default="fortiweb")
    appliance_id = db.Column(db.Integer, nullable=True, index=True)
    deploy_object = db.Column(db.String(200), nullable=False, default="")
    code = db.Column(db.Text, nullable=False, default="")
    status = db.Column(db.String(16), nullable=False, default="draft")
    analysis = db.Column(db.Text, nullable=False, default="{}")
    created_by = db.Column(db.String(64), nullable=False, default="")
    product = db.Column(db.String(32), nullable=False, default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow,
                           onupdate=datetime.utcnow, nullable=False)
    deployed_at = db.Column(db.DateTime, nullable=True)

    @property
    def analysis_obj(self) -> dict:
        try:
            v = json.loads(self.analysis or "{}")
            return v if isinstance(v, dict) else {}
        except Exception:
            return {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "target": self.target,
            "appliance_id": self.appliance_id, "deploy_object": self.deploy_object,
            "status": self.status, "created_by": self.created_by,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

    def __repr__(self) -> str:
        return f"<LuaScript {self.id} {self.name!r} {self.target}>"


class AcmeDnsProvider(db.Model):
    """A DNS-01 provider the Certificate Manager can drive.

    THE CATALOG IS DATA, NOT CODE. Rows are seeded INSERT-ONLY from the
    git-tracked ``acme_providers.yaml`` at boot (same contract as the endpoint
    registry): an operator edit always wins and a brand-new provider is a row,
    not a deploy. ``fields`` is the JSON list of environment variables the
    provider reads — the Settings form is rendered FROM it, so supporting a
    provider nobody anticipated needs no template change either.

    Credentials are NOT stored here. They live per provider in ``app_settings``
    under ``certmgr.acme.creds.<slug>``, with every field marked ``secret``
    Fernet-encrypted (see services.settings_store.acme_provider_creds).
    """

    __tablename__ = "acme_dns_providers"

    id = db.Column(db.Integer, primary_key=True)
    slug = db.Column(db.String(64), unique=True, nullable=False, index=True)
    label = db.Column(db.String(160), nullable=False, default="")
    # Value handed to the ACME client's DNS selector (lego: `--dns <flag>`).
    flag = db.Column(db.String(64), nullable=False, default="")
    doc_url = db.Column(db.String(300), nullable=False, default="")
    # JSON list: [{env, label, secret, required, help, default}, …]
    fields = db.Column(db.Text, nullable=False, default="[]")
    # True = shipped in acme_providers.yaml (protected from delete, still editable).
    builtin = db.Column(db.Boolean, nullable=False, default=False)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    sort = db.Column(db.Integer, nullable=False, default=100)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow,
                           onupdate=datetime.utcnow, nullable=False)

    @property
    def field_list(self) -> list[dict]:
        try:
            v = json.loads(self.fields or "[]")
            return [f for f in v if isinstance(f, dict) and f.get("env")]
        except Exception:  # noqa: BLE001 — a corrupt row must not 500 Settings
            return []

    @property
    def secret_envs(self) -> list[str]:
        return [str(f["env"]) for f in self.field_list if f.get("secret")]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "slug": self.slug, "label": self.label,
            "flag": self.flag, "doc_url": self.doc_url,
            "fields": self.field_list, "builtin": bool(self.builtin),
            "enabled": bool(self.enabled), "sort": self.sort,
        }

    def __repr__(self) -> str:
        return f"<AcmeDnsProvider {self.slug!r} flag={self.flag!r}>"


# ---------------------------------------------------------------------------
# Deep monitors (Monitoring → Deep monitors)
# ---------------------------------------------------------------------------

class MonitorProbe(db.Model):
    """One configured deep check: a service URL, an interface table, or a daemon.

    Kept as DATA rather than code so adding a monitor is a row, not a deploy —
    the same contract as ``registry_endpoints`` and ``acme_dns_providers``. A
    probe with no ``appliance_id`` is a bare URL check (useful for the published
    hostname in front of a VIP, which may traverse an upstream proxy).
    """

    __tablename__ = "monitor_probe"

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(
        db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
        nullable=True, index=True)
    kind = db.Column(db.String(16), nullable=False, default="https", index=True)
    name = db.Column(db.String(120), nullable=False, default="")
    note = db.Column(db.String(250), nullable=True, default="")
    enabled = db.Column(db.Boolean, nullable=False, default=True)

    # https
    target = db.Column(db.String(120), nullable=True, default="")   # policy name
    url = db.Column(db.String(500), nullable=True, default="")
    expect_status = db.Column(db.Integer, nullable=False, default=0)  # 0 = any <400
    # NULL on any threshold column below means INHERIT (see
    # ``services.thresholds``): the value is resolved at grading time from the
    # appliance's product scope, then from the shipped default. ``0`` is a
    # different answer -- it disables that level -- and the two must stay
    # distinguishable, which is why none of these carries a non-null default any
    # more. Stamping 80/95 at creation is exactly how all 42 live probes came to
    # hold one identical, never-chosen pair.
    warn_ms = db.Column(db.Integer, nullable=True, default=None)
    tls_warn_days = db.Column(db.Integer, nullable=True, default=None)

    # interface
    stale_after_h = db.Column(db.Integer, nullable=True, default=None)

    # proxyd / process. `warn_cpu` is legacy: the daemon's CPU cannot be read
    # from a single BusyBox top shot, so the box CPU threshold moved to its own
    # `cpu` probe. Kept as the seed value when an old probe is split.
    process_name = db.Column(db.String(48), nullable=True, default="proxyd")
    warn_cpu = db.Column(db.Integer, nullable=False, default=80)
    warn_mem = db.Column(db.Integer, nullable=False, default=80)

    # cpu / memory — box metrics from `get system performance`. Two levels so a
    # warning does not have to escalate to a page; 0 disables that level.
    warn_pct = db.Column(db.Integer, nullable=True, default=None)
    crit_pct = db.Column(db.Integer, nullable=True, default=None)

    # sessions / policy_sessions / throughput / transactions — ABSOLUTE
    # thresholds, because a session count and a Mbps figure have no percentage
    # of anything to be measured against. Unit depends on the kind and is
    # published in ``deep_monitor.NUM_UNIT``; 0 disables that level, matching
    # the warn_pct/crit_pct convention.
    warn_num = db.Column(db.Float, nullable=True, default=None)
    crit_num = db.Column(db.Float, nullable=True, default=None)

    timeout_s = db.Column(db.Integer, nullable=False, default=10)
    interval_min = db.Column(db.Integer, nullable=False, default=3)
    retention = db.Column(db.Integer, nullable=False, default=500)

    # Targeted, EXPIRING suppression. A probe that is suppressed still runs,
    # still stores samples and still shows its real status on its own row --
    # what it stops doing is raising the device roll-up and the mail. That is
    # the difference between silencing a known-dead policy and hiding it: the
    # fact stays on the page with a visible chip and a reason, and it comes
    # back on by itself when nobody renews it. A permanent silence has no such
    # property, which is why there is no "suppress forever".
    suppress_until = db.Column(db.DateTime, nullable=True)
    suppress_reason = db.Column(db.String(200), nullable=True, default="")

    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    last_run_at = db.Column(db.DateTime, nullable=True)
    last_status = db.Column(db.String(16), nullable=False, default="unknown")
    last_detail = db.Column(db.String(1000), nullable=True, default="")

    appliance = db.relationship("Appliance", lazy="joined")
    # NOT passive_deletes: the ORM must issue the child deletes itself. The FK
    # carries ON DELETE CASCADE for direct SQL, but SQLite ships with foreign
    # keys DISABLED, so leaning on the engine would leak orphan samples on any
    # non-Postgres deployment (and in the test suite). Retention caps a probe at
    # a few hundred rows, so the extra SELECT is free.
    samples = db.relationship(
        "MonitorSample", backref="probe", lazy="dynamic",
        cascade="all, delete-orphan")
    rollups = db.relationship(
        "MonitorRollup", backref="probe", lazy="dynamic",
        cascade="all, delete-orphan")

    # ── suppression ─────────────────────────────────────────────────────
    @property
    def suppressed(self) -> bool:
        """True while an unexpired suppression window is in force."""
        from datetime import datetime
        return bool(self.suppress_until
                    and self.suppress_until > datetime.utcnow())

    @property
    def suppress_note(self) -> str:
        if not self.suppressed:
            return ""
        return "%s (until %s UTC)" % (
            (self.suppress_reason or "no reason recorded"),
            self.suppress_until.strftime("%Y-%m-%d %H:%M"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "kind": self.kind, "name": self.name,
            "note": self.note or "", "enabled": bool(self.enabled),
            "appliance_id": self.appliance_id,
            "appliance": getattr(self.appliance, "name", "") or "",
            "device_kind": getattr(self.appliance, "kind", "") or "",
            "target": self.target or "", "url": self.url or "",
            "expect_status": self.expect_status, "warn_ms": self.warn_ms,
            "tls_warn_days": self.tls_warn_days,
            "stale_after_h": self.stale_after_h,
            "process_name": self.process_name or "proxyd",
            "warn_cpu": self.warn_cpu, "warn_mem": self.warn_mem,
            "warn_pct": self.warn_pct, "crit_pct": self.crit_pct,
            "warn_num": self.warn_num or 0, "crit_num": self.crit_num or 0,
            "timeout_s": self.timeout_s, "interval_min": self.interval_min,
            "retention": self.retention,
            "last_run_at": self.last_run_at.isoformat(timespec="seconds")
                           if self.last_run_at else "",
            "last_status": self.last_status or "unknown",
            "last_detail": self.last_detail or "",
        }

    def __repr__(self) -> str:
        return f"<MonitorProbe {self.kind} {self.name!r}>"


class MonitorSample(db.Model):
    """One observation of a :class:`MonitorProbe`.

    ``fingerprint`` is what makes drift detectable: the PID set for a process,
    the ``name→ip/status`` hash for interfaces, the body hash for HTTPS. A
    sample whose fingerprint differs from its predecessor is an event even when
    every individual value still looks healthy.
    """

    __tablename__ = "monitor_sample"

    id = db.Column(db.Integer, primary_key=True)
    probe_id = db.Column(
        db.Integer, db.ForeignKey("monitor_probe.id", ondelete="CASCADE"),
        nullable=False, index=True)
    ts = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    status = db.Column(db.String(16), nullable=False, default="unknown")
    ok = db.Column(db.Boolean, nullable=False, default=False)
    value_num = db.Column(db.Float, nullable=True)    # latency ms | cpu% | ifaces with IP
    value2_num = db.Column(db.Float, nullable=True)   # tls days | mem% | iface count
    fingerprint = db.Column(db.String(64), nullable=True, default="")
    detail = db.Column(db.String(1000), nullable=True, default="")
    payload = db.Column(db.Text, nullable=True, default="")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "ts": self.ts.isoformat(timespec="seconds"),
            "status": self.status, "ok": bool(self.ok),
            "value_num": self.value_num, "value2_num": self.value2_num,
            "fingerprint": self.fingerprint or "",
            "detail": self.detail or "",
        }

    def __repr__(self) -> str:
        return f"<MonitorSample probe={self.probe_id} {self.status}>"

class MonitorRollup(db.Model):
    """A pre-aggregated bucket of :class:`MonitorSample` rows.

    Raw samples are capped per probe (``retention``), so without this table the
    deep monitors could only ever chart the last ~two days. Buckets buy depth at
    roughly 100 bytes an hour: 90 days hourly plus 2 years daily costs under
    400 KB per probe, against ~35 MB if the raw rows (and their CLI payloads)
    were kept for the same window.

    Both extremes of a bucket are stored, not just the mean: a spike that lasted
    four minutes inside an hour is invisible in an average and is exactly what
    an operator is looking for.
    """

    __tablename__ = "monitor_rollup"
    __table_args__ = (
        db.UniqueConstraint("probe_id", "span", "bucket", name="uq_rollup_bucket"),
    )

    id = db.Column(db.Integer, primary_key=True)
    probe_id = db.Column(
        db.Integer, db.ForeignKey("monitor_probe.id", ondelete="CASCADE"),
        nullable=False, index=True)
    span = db.Column(db.String(8), nullable=False, default="hour", index=True)
    bucket = db.Column(db.DateTime, nullable=False, index=True)

    samples = db.Column(db.Integer, nullable=False, default=0)
    ok_n = db.Column(db.Integer, nullable=False, default=0)
    warn_n = db.Column(db.Integer, nullable=False, default=0)
    crit_n = db.Column(db.Integer, nullable=False, default=0)
    error_n = db.Column(db.Integer, nullable=False, default=0)
    # Fingerprint transitions inside the bucket: PID sets, interface maps.
    changes = db.Column(db.Integer, nullable=False, default=0)

    v_min = db.Column(db.Float, nullable=True)
    v_avg = db.Column(db.Float, nullable=True)
    v_max = db.Column(db.Float, nullable=True)
    v2_min = db.Column(db.Float, nullable=True)
    v2_avg = db.Column(db.Float, nullable=True)
    v2_max = db.Column(db.Float, nullable=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "bucket": self.bucket.isoformat(timespec="seconds"),
            "span": self.span, "samples": self.samples,
            "ok_n": self.ok_n, "warn_n": self.warn_n,
            "crit_n": self.crit_n, "error_n": self.error_n,
            "changes": self.changes,
            "v_min": self.v_min, "v_avg": self.v_avg, "v_max": self.v_max,
            "v2_min": self.v2_min, "v2_avg": self.v2_avg, "v2_max": self.v2_max,
        }

    def __repr__(self) -> str:
        return f"<MonitorRollup probe={self.probe_id} {self.span} {self.bucket}>"
