"""Device maintenance, one answer for the five products.

What the Devices section offers on a row (:func:`actions`) and what SATOM can
really send (:data:`REBOOT`, :func:`native_backup`, :func:`restore`) come from
the same tables, so a button cannot promise what the code behind it refuses. An
action a product does not have is drawn disabled with the reason
(:data:`NOT_AVAILABLE`); it is never left out and never guessed.

Every transport was measured on a lab unit of its product before it was wired
(2026-12-29): fgt02 8.0.3, faz02 7.6.7, fac01 8.0.3, fortiadc15 8.0.4.
"""
from __future__ import annotations

import posixpath
import re
import socket
from collections import Counter
from datetime import datetime, timezone

KINDS = ("fortiweb", "fortiadc", "fortigate", "fortianalyzer", "fortiauthenticator")

#: The actions of a device, in the order the pages draw them:
#: ``key: (label, icon, endpoint, permission, whole box?)``. ``permission`` is
#: the one the route asks for; "whole box" actions live on one row per device.
ACTIONS: dict[str, tuple] = {
    "inspector": ("Policy Inspector", "bi-diagram-2", "appliances.inspector", "appliances.view", False),
    "rediscover": ("Rediscovery", "bi-arrow-repeat", "appliances.rediscover", "appliances.view", False),
    "console": ("Console", "bi-terminal", "appliances.console", "appliances.apply", True),
    "backups": ("Backups", "bi-cloud-arrow-down", "backups.list_backups", "backups.view", True),
    "server_backup": ("Scheduled backup", "bi-calendar-check", "appliances.server_backup",
                      "appliances.view", True),
    "restore": ("Restore", "bi-arrow-counterclockwise", "appliances.restore", "backups.restore", True),
    "reboot": ("Reboot", "bi-power", "appliances.reboot", "appliances.apply", True),
    "upgrade_prep": ("Upgrade Preparation", "bi-clipboard-check", "appliances.upgrade_prep",
                     "appliances.apply", True),
    "upgrade": ("Upgrade Firmware", "bi-cloud-arrow-up", "appliances.upgrade", "appliances.apply", True),
    "boot_partition": ("Boot Partition", "bi-hdd-stack", "appliances.downgrade", "appliances.apply", True),
    "failover": ("HA Failover", "bi-arrow-left-right", "appliances.failover", "appliances.apply", True),
    "migrate": ("Migrate into", "bi-box-arrow-in-down-right", "appliances.migrate", "backups.restore", True),
}

_NO_POLICIES = "%s publishes no services: it has no traffic policies to inspect."
_FORTIWEB_MIGRATION = "Copying one device into another is a FortiWeb function; use Backups and Restore here."

#: ``{kind: {action: why it is not there}}``. Not listed = it works.
NOT_AVAILABLE: dict[str, dict[str, str]] = {
    "fortiadc": {"migrate": _FORTIWEB_MIGRATION},
    "fortigate": {
        "boot_partition": "FortiOS gives no API to choose the boot partition, and a FortiGate-VM has "
                          "only one. On hardware use `execute set-next-reboot` in its own console.",
        "failover": "No HA failover command has been checked on a FortiGate cluster yet.",
        "migrate": _FORTIWEB_MIGRATION,
    },
    "fortianalyzer": {
        "inspector": _NO_POLICIES % "FortiAnalyzer",
        "boot_partition": "FortiAnalyzer keeps one firmware partition, so there is no other one to boot.",
        "failover": "No HA failover command has been checked on a FortiAnalyzer cluster yet.",
        "migrate": _FORTIWEB_MIGRATION,
    },
    "fortiauthenticator": {
        "inspector": _NO_POLICIES % "FortiAuthenticator",
        "upgrade": "FortiAuthenticator installs firmware only through its own web wizard "
                   "(System > Firmware); it has no API or CLI for it.",
        "boot_partition": "FortiAuthenticator offers no choice of boot partition in its GUI, API or CLI.",
        "failover": "No HA failover command has been checked on a FortiAuthenticator cluster yet.",
        "migrate": _FORTIWEB_MIGRATION,
    },
}


def why_not(appliance, key: str) -> str:
    """Why this device does not have the action ``key``; "" = it has it."""
    kind = getattr(appliance, "kind", "") or "fortiweb"
    if kind not in KINDS:
        return "SATOM has no device actions for %s." % kind
    reason = NOT_AVAILABLE.get(kind, {}).get(key, "")
    if not reason and key == "failover" and not (
            getattr(appliance, "is_cluster", False) or getattr(appliance, "is_cluster_member", False)):
        reason = "This device is not registered as an HA cluster."
    return reason


def actions(appliance, can, *, device_scope: bool = True) -> list[dict]:
    """What to draw for one row: ``[{key, label, icon, endpoint, why}]``.

    ``can`` = the user's permission check; an action the user may not run is
    left out, one the PRODUCT does not have stays with its ``why``. On an ADOM
    row the whole-box actions are left out: they live on the row that owns the
    device (``models.owns_device_scope``)."""
    out = []
    for key, (label, icon, endpoint, permission, whole_box) in ACTIONS.items():
        if whole_box and not device_scope:
            continue
        if not can(permission) or (key in ("restore", "migrate") and not can("user_manage")):
            continue
        if key == "inspector" and appliance.kind == "fortiadc":
            label = "VS Inspector"
        elif key == "inspector" and appliance.kind == "fortigate":
            label, endpoint = "Policy traffic", "fgt.policy_traffic"
        out.append({"key": key, "label": label, "icon": icon, "endpoint": endpoint,
                    "why": why_not(appliance, key)})
    return out


# --------------------------------------------------------------------------- #
#  Reboot                                                                      #
# --------------------------------------------------------------------------- #
def _reboot_adc(appliance, reason: str) -> tuple[bool, str]:
    from . import adc_ops
    client = appliance.build_client(timeout=30)
    status, payload = adc_ops.reboot(client)
    ok = status < 400 and str(payload).strip() in ("0", "None", "")
    return ok, "HTTP %s, answer %s" % (status, payload)


def _reboot_api(appliance, reason: str) -> tuple[bool, str]:
    return appliance.build_client(timeout=30).reboot(reason)


def _reboot_cli(appliance, reason: str) -> tuple[bool, str]:
    from .ssh_console import FortiWriteSSH
    with FortiWriteSSH(appliance, timeout=20.0) as ssh:
        out = ssh.run_action("execute reboot", maxt=12.0)
    return "y/n" in out.replace(" ", ""), out[-300:].strip()


#: ``{kind: how to reboot it}``. FortiWeb keeps its measured REST call in
#: ``scheduled_actions.REBOOT_TRANSPORT``, which reads this table for the rest.
REBOOT = {
    "fortiadc": ("GET /api/platform/reboot", _reboot_adc),
    "fortigate": ("POST /api/v2/monitor/system/os/reboot", _reboot_api),
    "fortianalyzer": ("exec /sys/reboot", _reboot_api),
    "fortiauthenticator": ("execute reboot (SSH)", _reboot_cli),
}


# --------------------------------------------------------------------------- #
#  Backup                                                                      #
# --------------------------------------------------------------------------- #
class NoPassword(RuntimeError):
    """The product encrypts its backup and no backup password is set."""


def device_password() -> str:
    """Settings > Backup Server > device backup password ('' = not set)."""
    from . import settings_store
    return settings_store.backup_server(reveal_secret=True).get("device_password") or ""


def native_backup(appliance) -> tuple[bytes, str, str]:
    """The file the device itself can restore: ``(bytes, name, note)``.

    FortiAnalyzer is not here: its full backup is hundreds of megabytes and the
    unit writes it straight to the backup server (:func:`faz_backup_to_server`)."""
    kind = appliance.kind
    if kind == "fortiweb":
        from . import backup
        data, name = backup.cli_backup(appliance.build_client(timeout=120))
        return data, name, "The device's own CLI backup (REST)."
    if kind == "fortiadc":
        from . import adc_ops
        data, name = adc_ops.config_package(appliance.build_client(timeout=180))
        return data, name, "The device's own configuration package (REST)."
    if kind == "fortiauthenticator":
        from ..clients.fortiauthenticator_gui import FacGuiRecovery
        with FacGuiRecovery(appliance, timeout=120.0) as gui:
            data, name = gui.backup()
        return data, name, "The unit's own backup (System > Recovery)."
    if kind == "fortigate":
        password = device_password()
        if not password:
            raise NoPassword("FortiOS only hands over a backup encrypted with a password: set the "
                             "device backup password in Settings > Backup Server")
        client = appliance.build_client(timeout=180)
        profile = client.admin_profile()
        data = client.config_backup(password)
        note = "The device's own backup, encrypted with the device backup password."
        if profile != "super_admin":
            note += (" Its secrets are masked, so it cannot be restored: the API administrator "
                     "has the profile %r and FortiOS asks for super_admin." % (profile or "unknown"))
        return data, "%s.conf" % appliance.name, note
    raise RuntimeError("%s has no backup file SATOM can download" % kind)


def _cli_word(value: str, what: str) -> str:
    """A value for a device command line. The CLI has no safe quoting for
    these characters (``?`` even opens its help), so they are refused."""
    if not value or re.search(r"[^\x21-\x7e]|[\"'\\?;|&]", value):
        raise RuntimeError("%s is empty or has a character the FortiAnalyzer CLI cannot take "
                           "(space, quote, backslash, ?, ;, | or &)" % what)
    return value


def _faz_server_words(cfg: dict) -> tuple[str, str, str]:
    host = socket.gethostbyname(cfg["host"])       # its CLI takes an address
    port = int(cfg.get("port") or 22)
    return (host if port == 22 else "%s:%d" % (host, port),
            _cli_word(cfg.get("username") or "", "the backup server user"),
            _cli_word(cfg.get("password") or "", "the backup server password"))


def faz_backup_to_server(appliance, remote_path: str) -> str:
    """Tell a FortiAnalyzer to write its full backup to ``remote_path`` on the
    backup server. Returns the unit's answer; raises when it did not say Ok."""
    from . import settings_store
    from .ssh_console import FortiWriteSSH
    password = _cli_word(device_password(), "the device backup password")
    address, user, secret = _faz_server_words(settings_store.backup_server(reveal_secret=True))
    with FortiWriteSSH(appliance, timeout=20.0) as ssh:
        out = ssh.run_action("execute backup all-settings sftp %s %s %s %s %s" % (
            address, _cli_word(remote_path, "the file path"), user, secret, password),
            secrets=(secret, password), maxt=900.0)
    if "Ok." not in out:
        raise RuntimeError("the unit did not finish the backup: %s" % (out[-300:].strip() or "no answer"))
    return out[-300:].strip()


# --------------------------------------------------------------------------- #
#  Restore                                                                     #
# --------------------------------------------------------------------------- #
def _object_counts(text: str) -> Counter:
    """``{config path: entries}`` of a CLI configuration. Re-salted secrets
    make two exports of one configuration differ as text; the entries do not."""
    stack: list[str] = []
    out: Counter = Counter()
    for line in (text or "").splitlines():
        word = line.strip()
        if word.startswith("config "):
            stack.append(word[7:])
        elif word == "end" and stack:
            stack.pop()
        elif word.startswith("edit ") and stack:
            out[" / ".join(stack)] += 1
    return out


def restore_refusal(appliance, data: bytes, password: str = "") -> str:
    """Why this file cannot be restored on this device ("" = it can be sent).
    Reads the file only; the device is not touched."""
    kind, head = appliance.kind, bytes(data[:4096])
    dump = ("this is the readable text of the configuration, which the device cannot restore. "
            "Take a backup with the method \"Device file\" and restore that one")
    if kind == "fortiadc":
        from . import adc_ops
        if not adc_ops.is_config_package(data):
            return dump if head.lstrip().startswith((b"config", b"#config")) else \
                "this is not a FortiADC configuration package (.zip)"
    elif kind == "fortiauthenticator":
        from ..clients.fortiauthenticator_gui import BACKUP_MAGIC
        if not head.startswith(BACKUP_MAGIC):
            return dump if head.lstrip().startswith((b"config", b"#config")) else \
                "this is not a FortiAuthenticator backup"
    elif kind == "fortigate":
        if head.startswith(b"#FGBK"):
            if not password:
                return "this backup is encrypted: enter its password"
        elif not head.startswith(b"#config-version=F"):
            return "this is not a FortiGate configuration"
        elif b"#password_mask=1" in head:
            return "the secrets in this file are masked: restoring it would lose them"
    return ""


def restore(appliance, data: bytes, filename: str, *, password: str = "",
            dry_run: bool = True) -> dict:
    """Send a stored file to a FortiADC, FortiGate or FortiAuthenticator. The
    same answer shape as :func:`backup.restore`, so one page reads both."""
    kind = appliance.kind
    if kind == "fortigate" and not password and data[:5] == b"#FGBK":
        password = device_password()
    why = restore_refusal(appliance, data, password)
    if why:
        raise ValueError(why)
    client = appliance.build_client(timeout=300) if kind != "fortiauthenticator" else None
    endpoint = {"fortiadc": "POST /api/system_global/restore_config_local",
                "fortigate": "POST /api/v2/monitor/system/config/restore",
                "fortiauthenticator": "POST /system/recovery/"}[kind]
    out = {"dry_run": dry_run, "filename": filename, "size": len(data), "endpoint": endpoint,
           "encrypted": data[:5] == b"#FGBK", "converted": False}
    if kind == "fortigate":
        profile = client.admin_profile()
        if profile != "super_admin":
            raise ValueError("FortiOS only lets an API administrator with the super_admin profile "
                             "restore, and this one has %r" % (profile or "an unknown profile"))
    if dry_run:
        out.update(ok=True, message="DRY-RUN — %s (%s bytes) would be sent to %s, which applies it "
                                    "and reboots. Nothing was sent." % (
                                        filename, "{:,}".format(len(data)), appliance.name))
        return out
    if kind == "fortiadc":
        from . import adc_ops
        ok, answer = adc_ops.restore_package(client, data, filename, password)
    elif kind == "fortigate":
        ok, answer = client.config_restore(data, password)
    else:
        from ..clients.fortiauthenticator_gui import FacGuiRecovery
        with FacGuiRecovery(appliance, timeout=180.0) as gui:
            ok, answer = gui.restore(data, filename, password)
            if ok:
                gui.close(logout=False)          # it is going down: nobody to log out from
    out.update(ok=ok, accepted=ok, message=answer)
    return out


def restore_faz(appliance, remote_path: str, *, dry_run: bool = True) -> dict:
    """Restore a FortiAnalyzer from a full backup on the backup server: the
    unit downloads it itself. Same answer shape as :func:`restore`."""
    from . import settings_store
    from .ssh_console import FortiWriteSSH
    password = _cli_word(device_password(), "the device backup password")
    address, user, secret = _faz_server_words(settings_store.backup_server(reveal_secret=True))
    out = {"dry_run": dry_run, "filename": posixpath.basename(remote_path), "size": 0,
           "endpoint": "execute restore all-settings sftp", "encrypted": True, "converted": False}
    if dry_run:
        out.update(ok=True, message="DRY-RUN — %s would download %s from the backup server, apply it "
                                    "and reboot. Nothing was sent." % (appliance.name, remote_path))
        return out
    with FortiWriteSSH(appliance, timeout=20.0) as ssh:
        answer = ssh.run_action("execute restore all-settings sftp %s %s %s %s %s" % (
            address, _cli_word(remote_path, "the file path"), user, secret, password),
            secrets=(secret, password), maxt=900.0)
    ok = "y/n" in answer.replace(" ", "") and not re.search(r"\bfail|\berror|invalid", answer, re.I)
    out.update(ok=ok, accepted=ok, message=(
        "the unit downloaded the backup and is rebooting to apply it" if ok
        else "the unit did not accept the backup: %s" % (answer[-250:].strip() or "no answer")))
    return out


def faz_install_image(appliance, image: bytes, filename: str) -> tuple[bool, str]:
    """Put the image on the backup server's firmware folder (unless the same
    file is already there) and tell the unit to install it from there."""
    from . import backup_server, settings_store
    from .ssh_console import FortiWriteSSH
    cfg = settings_store.backup_server(reveal_secret=True)
    address, user, secret = _faz_server_words(cfg)
    remote = posixpath.join(cfg.get("firmware_path") or "/firmware", posixpath.basename(filename))
    _cli_word(remote, "the image name")
    backup_server.put_bytes(remote, image)
    with FortiWriteSSH(appliance, timeout=20.0) as ssh:
        answer = ssh.run_action("execute restore image sftp %s %s %s %s" % (remote, address, user, secret),
                                secrets=(secret,), maxt=900.0)
    # 7.6.7 checks the image before it asks anything: "Invalid image file ... Command fail"
    ok = not re.search(r"\bfail|\berror|invalid|not match", answer, re.I) and \
        bool(re.search(r"\(\s*y\s*/\s*n\s*\)|\bOk\.|reboot|restart|going down", answer, re.I))
    return ok, answer[-250:].strip() or "no answer"


def after_restore(appliance, sent: bytes = b"", *, progress=None) -> dict:
    """Wait for the reboot and say what is proven. A FortiADC package is read
    back and compared entry by entry; the other files are opaque to SATOM, so
    for them the proof stops at "it rebooted and answers". Never raises."""
    from . import upgrade
    rec = upgrade.monitor_recovery(appliance, progress=progress, down_timeout=300.0, up_timeout=1200.0)
    out = {**rec, "verified": False, "compared": False, "mismatches": []}
    if not rec.get("recovered"):
        out["message"] = "the device did not answer again within %d s" % int(rec.get("elapsed_s") or 0)
        return out
    if appliance.kind != "fortiadc" or not sent:
        out["message"] = ("the device is back and answers. SATOM cannot read inside this file, so the "
                          "configuration was not compared: check it on the device")
        return out
    try:
        from . import adc_ops
        want = _object_counts(adc_ops.package_text(sent))
        have = _object_counts(adc_ops.package_text(
            adc_ops.config_package(appliance.build_client(timeout=180))[0]))
    except Exception as exc:  # noqa: BLE001
        out["message"] = "the device is back but its configuration could not be read (%s: %s)" % (
            type(exc).__name__, str(exc)[:200])
        return out
    out["compared"] = True
    out["mismatches"] = ["%s: %d entries sent, %d on the device" % (k, want[k], have[k])
                         for k in sorted(set(want) | set(have)) if want[k] != have[k]]
    out["verified"] = not out["mismatches"]
    out["message"] = ("verified: %d entries read back identical" % sum(want.values()) if out["verified"]
                      else "the configuration read back differs in %d tables" % len(out["mismatches"]))
    return out


def stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
