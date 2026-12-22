"""Hide private data in what an administrator hands to support.

Two layers, and only the second is optional:

* **Secrets are never kept.** :func:`scrub_fields` drops the value of every
  field whose NAME says secret (password, token, key, PSK, community, cookie,
  session, OTP...) before anything is stored, and :func:`secret_scan.redact`
  blanks credential-shaped text (PEM blocks, bearer headers, ``password=``).
  Nothing here can turn that off.
* **Private data is pseudonymised on request.** The administrator ticks the
  categories to hide when viewing or exporting an error report or a session:
  user names, e-mail addresses, IP addresses, host and appliance names,
  serial numbers and MAC addresses. Each distinct value becomes a stable
  label for the whole export (``user-1``, ``ip-2``, ``host-1``...), so the
  report still says "the same address failed three times" without saying
  which address.

``Pseudonymizer.walk`` rewrites every string inside a JSON-shaped value, which
is how a screen replay (rrweb events: DOM text and attributes) is hidden with
the same rules as a traceback.
"""
from __future__ import annotations

import ipaddress
import re

from . import secret_scan

#: The categories an administrator can hide, in display order.
CATEGORIES = ("users", "emails", "ips", "hosts", "hardware")

#: A field whose name matches this never has its value recorded.
SECRET_NAME = re.compile(
    r"pass|pwd|secret|token|key|psk|community|cookie|session|csrf|otp|totp|"
    r"auth|private|credential|cert|pin\b", re.I)

SECRET = "[secret]"

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d.])")
# Candidates only: every match is confirmed by ipaddress, so a clock time
# (12:34:56) or a Python "a::b" never counts.
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
# Fortinet serials: a product prefix then at least six digits (FGVM02TM12345678).
_SERIAL = re.compile(r"\bF[A-Z0-9-]{3,8}\d{6,}\b")
# Fully qualified names with a real top-level domain. "py" is left out on
# purpose: a traceback is full of "errors.py", and that is not a host.
_TLDS = ("com|net|org|io|mx|ch|de|fr|it|es|at|li|uk|eu|us|ca|br|ar|cl|co|nl|be|"
         "local|lan|internal|intra|corp|home|arpa|cloud|dev|app|info|biz")
_FQDN = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:%s)\b" % _TLDS,
                   re.I)
_KEEP_IPS = {"127.0.0.1", "0.0.0.0", "::1", "::"}


def parse_hide(value) -> tuple[str, ...]:
    """``?hide=users,ips`` (or a list of checkbox values) -> known categories.
    ``all`` means every category."""
    if not isinstance(value, (list, tuple)):
        value = [value]
    # ?hide=users&hide=ips and ?hide=users,ips mean the same
    items = [part for v in value for part in str(v or "").split(",")]
    items = [i.strip().lower() for i in items if i.strip()]
    if "all" in items:
        return CATEGORIES
    return tuple(c for c in CATEGORIES if c in items)


def scrub_fields(fields, *, limit: int = 200) -> dict:
    """``{name: value}`` safe to store: secret-named fields lose their value,
    every other value is credential-redacted and cut to ``limit`` chars."""
    out = {}
    for name, value in list((fields or {}).items())[:100]:
        name = str(name)[:80]
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(v) for v in value)
        if SECRET_NAME.search(name):
            out[name] = SECRET
        else:
            out[name] = secret_scan.redact(str(value))[:limit]
    return out


class Pseudonymizer:
    """Replace private values with stable labels for one export.

    ``known_users`` / ``known_hosts`` are exact strings (SATOM user names,
    appliance names and addresses) that no pattern could recognise.
    """

    def __init__(self, hide=CATEGORIES, *, known_users=(), known_hosts=()):
        self.hide = set(parse_hide(list(hide)))
        self._maps: dict[str, dict[str, str]] = {}
        self._users = self._exact(known_users) if "users" in self.hide else None
        self._hosts = self._exact(known_hosts) if "hosts" in self.hide else None

    @staticmethod
    def _exact(values):
        vals = sorted({str(v) for v in values if v and len(str(v)) >= 3},
                      key=len, reverse=True)
        if not vals:
            return None
        return re.compile(r"(?<![\w.-])(?:%s)(?![\w-])" % "|".join(map(re.escape, vals)))

    def label(self, kind: str, value: str) -> str:
        m = self._maps.setdefault(kind, {})
        if value not in m:
            m[value] = "%s-%d" % (kind, len(m) + 1)
        return m[value]

    @property
    def mapping_counts(self) -> dict:
        return {k: len(v) for k, v in self._maps.items()}

    def _ip(self, m):
        raw = m.group(0)
        try:
            ipaddress.ip_interface(raw)
        except ValueError:
            return raw
        if raw in _KEEP_IPS:
            return raw
        return self.label("ip", raw)

    def text(self, s):
        """``s`` with secrets blanked and every hidden category labelled."""
        if not isinstance(s, str) or not s:
            return s
        s = secret_scan.redact(s)
        if not self.hide:
            return s
        if "emails" in self.hide:
            s = _EMAIL.sub(lambda m: self.label("email", m.group(0)), s)
        if "hardware" in self.hide:
            s = _MAC.sub(lambda m: self.label("mac", m.group(0).lower()), s)
            s = _SERIAL.sub(lambda m: self.label("serial", m.group(0)), s)
        if "ips" in self.hide:
            s = _IPV4.sub(self._ip, s)
            s = _IPV6.sub(self._ip, s)
        if "hosts" in self.hide:
            if self._hosts is not None:
                s = self._hosts.sub(lambda m: self.label("host", m.group(0)), s)
            s = _FQDN.sub(lambda m: self.label("host", m.group(0).lower()), s)
        if "users" in self.hide and self._users is not None:
            s = self._users.sub(lambda m: self.label("user", m.group(0)), s)
        return s

    def walk(self, obj):
        """The same value with every string inside it passed through :meth:`text`
        (dict keys stay: they are field names and rrweb structure)."""
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, list):
            return [self.walk(v) for v in obj]
        if isinstance(obj, dict):
            return {k: self.walk(v) for k, v in obj.items()}
        return obj


def for_export(hide) -> Pseudonymizer:
    """A :class:`Pseudonymizer` that also knows this install's user names and
    appliance names/addresses (needs an app context)."""
    hide = parse_hide(hide)
    users, hosts = (), ()
    try:
        from ..models import Appliance, User
        if "users" in hide:
            users = [u for (u,) in User.query.with_entities(User.username).all()]
        if "hosts" in hide:
            hosts = []
            for name, host, vip in Appliance.query.with_entities(
                    Appliance.name, Appliance.host, Appliance.ha_vip).all():
                hosts += [name, host, vip]
    except Exception:  # noqa: BLE001 -- patterns still apply without the lists
        pass
    return Pseudonymizer(hide, known_users=users, known_hosts=hosts)


__all__ = ["CATEGORIES", "SECRET", "Pseudonymizer", "for_export",
           "parse_hide", "scrub_fields"]
