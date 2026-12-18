"""FortiWeb ADOMs as the device reports them, and the SATOM rows that read them.

A FortiWeb in ADOM mode is one appliance row per ADOM: the REST login token
carries exactly one ADOM (``vdom``; empty = root). This module answers the two
questions *Add appliance › Detect ADOMs* and the appliance page's *ADOMs…*
ask -- which ADOMs does the box have, and which of them have a row here.

Measured 2026-12-16 on fortiweb23 (7.6.8, ADOMs root/adom_a/adom_b):

* ADOM mode is ``cmdb/system/global`` ``adom-admin`` (``enable``/``disable``).
* ``system/status.adoms`` lists EVERY ADOM, to a global admin and to an admin
  whose ``domains`` is one ADOM, whatever ADOM the token names. With ADOMs off
  it answers ``[root]``.
* ``config vdom`` -> ``edit ?`` is NOT a list (2026-12-14: it showed root only).
"""
from __future__ import annotations

import re
from types import SimpleNamespace

GLOBAL_URN = "/api/v2.0/cmdb/system/global"
ADOMS_URN = "/api/v2.0/system/status.adoms"

# What FortiWeb accepts as an ADOM name, and nothing a URL or a row name could
# be bent with. Posted names are ALSO checked against a fresh detection.
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,63}$")


class AdomProbeError(Exception):
    """The device did not answer the ADOM questions (message is for the operator)."""


def target(*, host, port, username, password, verify_ssl, tls_name=None):
    """A detached stand-in for a row that does not exist yet (Add appliance).
    Never an ``Appliance``: setting its password would write the vault."""
    return SimpleNamespace(id=None, name=host, kind="fortiweb", host=host,
                           port=int(port or 443), username=username,
                           password=password, verify_ssl=bool(verify_ssl),
                           tls_name=tls_name, vdom=None, fw_version="")


def row_target(appliance):
    """Same stand-in built from a saved row, logged in WITHOUT its ADOM so the
    question is asked of the box (any admin gets the full list, measured). An
    HA cluster container is asked through its VIP or primary member."""
    if getattr(appliance, "is_cluster", False):
        from .ha import connection_row
        appliance = connection_row(appliance)
    return target(host=appliance.host, port=appliance.port,
                  username=appliance.username, password=appliance.password,
                  verify_ssl=appliance.verify_ssl,
                  tls_name=getattr(appliance, "tls_name", None))


def registered_for(appliance, *, adom_mode=False) -> dict[str, str]:
    """:func:`registered` for a saved row: an HA cluster container answers
    with the containers of its pair (services/fwb_global.peers), any other row
    with the rows of its chassis."""
    if not getattr(appliance, "is_cluster", False):
        return registered(kind=appliance.kind, host=appliance.host,
                          port=appliance.port, adom_mode=adom_mode)
    from . import fwb_global
    out: dict[str, str] = {}
    for r in sorted(fwb_global.peers(appliance, include_self=True), key=lambda x: x.id):
        if adom_mode and not (r.vdom or "").strip():
            continue
        out.setdefault(row_adom(r), r.name)
    return out


def _results(resp, what):
    code = getattr(resp, "status_code", None)
    if code != 200:
        from ..clients.base import response_summary
        if code == 401:
            from ..clients.fortiweb import AUTH_HINT
            raise AdomProbeError("%s: HTTP 401, the appliance rejected the "
                                 "credentials -- %s" % (what, AUTH_HINT))
        raise AdomProbeError("%s: HTTP %s %s" % (what, code, response_summary(resp)))
    try:
        return (resp.json() or {}).get("results")
    except ValueError as exc:
        raise AdomProbeError("%s: the answer is not JSON" % what) from exc


def adom_mode(global_row) -> bool:
    """``adom-admin = enable`` in a ``system/global`` row (dict or [dict])."""
    if isinstance(global_row, list):
        global_row = global_row[0] if global_row else {}
    return str((global_row or {}).get("adom-admin") or "").lower() == "enable"


def names_from(results) -> list[str]:
    """ADOM names out of ``status.adoms`` results: root first, then by name."""
    names = {str(r["name"]) for r in (results or [])
             if isinstance(r, dict) and _NAME_RE.match(str(r.get("name") or ""))}
    return sorted(names, key=lambda n: (n != "root", n.lower()))


def read_adoms(client) -> list[str]:
    return names_from(_results(client.get(ADOMS_URN), "ADOM list"))


def detect(tgt, *, client_cls=None) -> dict:
    """``{"enabled": bool, "adoms": [name, ...]}`` -- read-only, two GETs.
    Raises :class:`AdomProbeError` (connection errors propagate as they are)."""
    if client_cls is None:
        from ..clients.fortiweb import FortiWebClient as client_cls
    client = client_cls(tgt, timeout=20.0)
    if not adom_mode(_results(client.get(GLOBAL_URN), "system global")):
        return {"enabled": False, "adoms": ["root"]}
    names = read_adoms(client)
    if not names:
        raise AdomProbeError("ADOM list: ADOMs are enabled but the device listed none")
    return {"enabled": True, "adoms": names}


def row_adom(appliance) -> str:
    """The ADOM a row reads: empty vdom = root."""
    return (getattr(appliance, "vdom", "") or "").strip() or "root"


def registered(*, kind, host, port, adom_mode=False) -> dict[str, str]:
    """ADOM name -> name of the row that already reads it on this box.
    Same chassis rule as ``models.chassis_siblings`` (kind+host+port, no cluster)."""
    from ..models import Appliance
    rows = (Appliance.query
            .filter(Appliance.kind == kind, Appliance.host == host,
                    Appliance.port == int(port or 443),
                    Appliance.is_cluster.is_(False))
            .order_by(Appliance.id).all())
    out: dict[str, str] = {}
    for r in rows:
        # SI-0033 (2026-12-16): with ADOMs on, a row with NO ADOM holds none. It
        # read root on fortiweb23 (7.6.8), but on the tester's box it read none
        # of root's server policies -- root needs a row that names it.
        if adom_mode and not (r.vdom or "").strip():
            continue
        out.setdefault(row_adom(r), r.name)
    return out


def listing(detected: dict, reg: dict[str, str]) -> list[dict]:
    """What the picker shows: one entry per ADOM, the registered ones named."""
    return [{"name": n, "registered": reg.get(n)} for n in detected["adoms"]]


def base_name(name: str) -> str:
    """``fwb@adom_a`` -> ``fwb`` (the operators' ``<device>@<adom>`` convention)."""
    return (name or "").split("@", 1)[0].strip()


def row_name(base: str, adom: str, taken=None) -> str:
    if adom == "root" and taken and taken(base):
        return "%s@root" % base  # the plain name is the row with no ADOM
    return base if adom == "root" else "%s@%s" % (base, adom)


def pick(posted, detected: dict) -> tuple[list[str], list[str]]:
    """(chosen, refused): posted names kept only if the device listed them."""
    have = set(detected["adoms"])
    chosen, refused = [], []
    for raw in posted or []:
        n = str(raw or "").strip()
        if not n or n in chosen:
            continue
        (chosen if n in have else refused).append(n)
    return chosen, refused
