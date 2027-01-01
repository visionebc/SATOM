"""Hostname decommission — planned from the DNS & LB Lookup page.

The operator finds a name in *DNS Lookup*, sees which FortiWeb server policy or
FortiADC virtual server serves it, and retires the WHOLE service in one guarded
pass: the LB object and its exclusively-owned dependencies, the SNI member, the
certificate, the WAF profile, the WPP carve-outs, and the DNS records that
point at it.

What this module is NOT
----------------------
It is not a second delete engine. Every destructive step is executed by the
module that already owns it — ``policy_graph`` for the FortiWeb objects,
``cert_manager.remove_device_certificate`` for a certificate,
``exception_lifecycle.on_server_policy_deleted`` for carve-outs,
``FortiWebOps.delete`` (which runs ``delete_guard``) for everything else. This
module decides only WHAT to hand them, in what ORDER, and refuses to hand them
anything the operator has not been shown first. A second author for "may this
object be deleted" is exactly how a shared object dies alongside a service that
merely happened to reference it.

Three rules the plan never breaks
---------------------------------
1. **Nothing is deleted that was not previewed.** :func:`apply` re-plans and
   compares :func:`fingerprint` against the one the operator confirmed. A
   mismatch is a REFUSAL with the new plan attached, not a "close enough" —
   between preview and confirmation another session may have bound the
   certificate to a second policy, and that binding is the whole question.
2. **Unverifiable means kept, never deleted.** A device read that fails leaves
   the object with ``action=keep`` and a reason that says so. The one thing an
   operator must never get is a plan that reads "certificate: delete" because
   the box was unreachable while we asked who else uses it.
3. **Self-references are discounted, foreign ones are not.** The policy being
   deleted is itself a holder of its certificate and its WAF profile; counting
   it would make every certificate look shared and nothing would ever be
   cleaned up. So the holders THIS plan removes are subtracted — and only
   those. Anything left standing keeps the object.

Warnings vs blockers
--------------------
A **warning** needs an explicit acknowledgement and then proceeds; a
**blocker** cannot be acknowledged away. The distinction is the operator's
right to decide with their eyes open: a certificate that also fronts other
names through an SNI policy, or an alias whose CNAME chain leaves this service,
is a judgement call. A device we could not interrogate is not a judgement call
at all — it never reaches the plan as a delete.

The whole tree
--------------
``spo_tree`` walks what the service reaches, as a clone does, and says what
only this service uses. Of that, two groups go by themselves: the service's own
body (:data:`OWN`) and what SATOM's change log says SATOM created. The rest is
KEPT and offered (``optional``): being used by one service today does not make
an object part of it, somebody may have put it there for the next one. Each is
deleted only with a tick of its own, and so is every certificate, because a
private key cannot be read back from a device.
Before anything is deleted the objects that go are stored as CLI text with the
device's backups; when that copy cannot be kept nothing is deleted.
"""
from __future__ import annotations

import hashlib
import json

from . import spo_tree as T

# --------------------------------------------------------------------------- #
#  Vocabulary                                                                   #
# --------------------------------------------------------------------------- #

DELETE = "delete"
KEEP = "keep"
UNBIND = "unbind"          # a member/binding removed, its container survives

#: (key, title) in EXECUTION order. The UI renders the same order, so what the
#: operator reads top-to-bottom is what the box receives first-to-last.
STAGES: tuple[tuple[str, str], ...] = (
    ("dns", "DNS records"),
    ("policy", "Server Policy / Virtual Server"),
    ("sni", "SNI"),
    ("certificate", "Certificate"),
    ("wpp", "WAF Policy"),
    ("exceptions", "Carve-outs"),
)

# Warning codes — stable identifiers, so the UI, the audit line and the tests
# all name the same thing the plan does.
W_SNI_SHARED = "sni_shared"
W_ALIAS_FOREIGN = "alias_foreign"
W_READ_FAILED = "read_failed"
W_NO_DNS_BACKEND = "no_dns_backend"
W_STILL_NAMED = "still_named"
W_GSLB = "gslb_name"

#: The body of a service: objects that serve nothing once it is gone.
OWN = frozenset({
    T.FWB_VIP, "cmdb/server-policy/vserver", "cmdb/server-policy/server-pool",
    "cmdb/server-policy/http-content-routing-policy",
    "load_balance_pool", "load_balance_real_server", "load_balance_content_routing",
})

SERVER_POLICY_EP = "/api/v2.0/cmdb/server-policy/policy"
SNI_EP = "/api/v2.0/cmdb/system/certificate.sni"
SNI_MEMBERS_EP = SNI_EP + "/members"
# FortiADC logical endpoints (the client speaks logical names, not paths).
ADC_VS = "load_balance_virtual_server"
#: What the plan calls a FortiADC table; everything else is a "dependency".
ADC_KINDS = {
    "load_balance_pool": "pool",
    "security_waf_profile": "wpp",
    "load_balance_client_ssl_profile": "ssl-profile",
    "system_certificate_local_cert_group": "cert-group",
    "system_certificate_local": "certificate",
}


def _item(stage: str, kind: str, label: str, action: str, reason: str = "",
          **extra) -> dict:
    row = {"stage": stage, "kind": kind, "label": label, "action": action,
           "reason": reason, "mkey": "", "sub_mkey": "", "endpoint": "",
           "holders": []}
    row.update(extra)
    return row


def _norm(name: str) -> str:
    return (name or "").strip().rstrip(".").lower()


def _covers(pattern: str, name: str) -> bool:
    """Does certificate/DNS name *pattern* cover *name*? Wildcard-aware.

    ``*.a.com`` covers ``x.a.com`` but NOT ``a.com`` nor ``y.x.a.com`` — one
    label, exactly, which is what TLS says and what an operator expects when
    the plan claims a certificate "covers" the name being retired.
    """
    p, n = _norm(pattern), _norm(name)
    if not p or not n:
        return False
    if p == n:
        return True
    if p.startswith("*."):
        rest = p[2:]
        return n.endswith("." + rest) and n[: -(len(rest) + 1)].count(".") == 0
    return False


def _warn(code: str, text: str, blocking: bool = False) -> dict:
    return {"code": code, "text": text, "blocking": bool(blocking)}


# --------------------------------------------------------------------------- #
#  Fingerprint                                                                  #
# --------------------------------------------------------------------------- #

def fingerprint(plan: dict) -> str:
    """A digest of everything the plan would CHANGE.

    Only destructive items feed it, and those offered for a tick: an object that
    flips from ``keep`` to ``delete`` between preview and apply must invalidate
    the confirmation, and
    an object that stays kept for a differently-worded reason must not. Reasons
    and labels are deliberately excluded — they are prose, and re-wording a
    refusal would otherwise invalidate every confirmation in flight.
    """
    parts = []
    for it in plan.get("items", []):
        if it.get("action") in (DELETE, UNBIND) or it.get("optional"):
            parts.append("|".join([
                str(it.get("stage") or ""), str(it.get("kind") or ""),
                "optional" if it.get("optional") else str(it.get("action") or ""),
                str(it.get("mkey") or ""),
                str(it.get("sub_mkey") or ""), str(it.get("endpoint") or ""),
                str(it.get("backend_id") or ""),
            ]))
    parts.sort()
    blob = json.dumps({"target": plan.get("target", {}), "parts": parts},
                      sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
#  DNS stage                                                                    #
# --------------------------------------------------------------------------- #

def _dns_items(hostname: str, aliases: set, backends,
               addresses: set | None = None, alone: bool = True) -> tuple[list, list]:
    """Records to remove, plus warnings.

    A name on the certificate or in the SNI policy is only a HINT: a shared
    certificate carries the names of other live sites. A record is deleted when
    its name is the hostname itself, or an alias this service really owns: an
    address record on one of the service's own ``addresses``, or a CNAME that
    lands on an owned name. Anything else is another service: it is kept, and it raises
    :data:`W_ALIAS_FOREIGN`, because deleting it would take out a service this
    plan never looked at. The hostname's addresses stand in when the service's
    are not known, and the other way round; when both are, the address must be
    in both, because the hostname's may be a public one other sites share. When another service answers on the same address (``alone`` is
    False) an address says nothing about whose a name is.
    """
    items: list = []
    warnings: list = []
    host = _norm(hostname)
    targets = {a for a in ({host} | {_norm(x) for x in aliases}) if a}
    if not targets:
        return items, warnings
    if not backends:
        warnings.append(_warn(
            W_NO_DNS_BACKEND,
            "No DNS backend carries the DNS role, so no record can be removed "
            "here — the name will keep resolving after the service is gone."))
        return items, warnings

    for row in backends:
        try:
            prov = row.instance()
        except Exception as exc:  # noqa: BLE001 — one dead backend is not fatal
            warnings.append(_warn(
                W_READ_FAILED,
                "DNS backend %s could not be opened (%s); its records were NOT "
                "inspected." % (row.name, exc)))
            continue
        found: list = []
        for alias in sorted(targets):
            try:
                records = prov.list_records(name=alias)
            except Exception as exc:  # noqa: BLE001 — ProviderError included
                warnings.append(_warn(
                    W_READ_FAILED,
                    "%s could not be read on backend %s (%s); its records were "
                    "left alone." % (alias, row.name, exc)))
                continue
            # A provider that answers a prefix search with the whole zone must
            # not turn into a zone wipe.
            found += [(_norm(getattr(rec, "name", "")),
                       str(getattr(rec, "type", "") or "").upper(),
                       _norm(getattr(rec, "value", "")), rec)
                      for rec in records or []
                      if _norm(getattr(rec, "name", "")) in targets]

        at_host = {v for n, kind, v, _r in found
                   if n == host and kind in ("A", "AAAA")}
        # Known from both sides, an address must be in both.
        mine = at_host & set(addresses) if at_host and addresses else at_host | set(addresses or ())
        owned = (targets & {host}) | {n for n, kind, v, _r in found
                                      if alone and kind in ("A", "AAAA") and v in mine}
        while more := {n for n, kind, v, _r in found
                       if kind == "CNAME" and v in owned} - owned:
            owned |= more
        # Owned through one record, but another one leads elsewhere (a name
        # balanced over two services): that record is not ours either.
        for rname, rtype, rvalue, rec in found:
            label = "%s %s → %s (%s)" % (rtype, getattr(rec, "name", ""),
                                         getattr(rec, "value", ""), row.name)
            ours = rname in owned
            if rtype == "CNAME":
                ours = ours and (not rvalue or rvalue in owned)
            elif rtype in ("A", "AAAA"):
                ours = ours and (rname == host or rvalue in mine)
            if not ours:
                warnings.append(_warn(
                    W_ALIAS_FOREIGN,
                    "%s %s points to %s, which is not part of this service "
                    "— kept." % (rtype, getattr(rec, "name", ""),
                                 getattr(rec, "value", ""))))
            items.append(_item("dns", "record", label, DELETE if ours else KEEP,
                               "" if ours else "points outside this service",
                               mkey=str(getattr(rec, "id", "")),
                               backend_id=row.id,
                               record=rec.as_dict()))
    return items, warnings


# --------------------------------------------------------------------------- #
#  Shared helpers                                                               #
# --------------------------------------------------------------------------- #

def _cert_row(appliance_id: int, cert_name: str):
    from ..models import DeviceCertificate
    if not cert_name:
        return None
    return (DeviceCertificate.query
            .filter_by(appliance_id=appliance_id, name=cert_name).first())


def _cert_names(row) -> list[str]:
    """CN + SANs of a cached certificate row (``[]`` when it was never scanned)."""
    if row is None:
        return []
    out = [getattr(row, "cn", "") or ""]
    out += [s for s in (getattr(row, "sans", []) or [])]
    return [s for s in out if s]


def _uncovered(names, hostname: str) -> list[str]:
    """The certificate names this decommission does NOT account for."""
    return sorted({n for n in names
                   if not _covers(n, hostname) and _norm(n) != _norm(hostname)})


def _cert_note(names, hostname: str) -> str:
    """What to know before ticking a certificate."""
    extra = _uncovered(names, hostname)
    if names and not extra:
        return ""
    return (" It covers %s." % ", ".join(extra) if extra
            else " It covers names SATOM has not read yet.")


# --------------------------------------------------------------------------- #
#  FortiWeb planning                                                            #
# --------------------------------------------------------------------------- #

def _sni_members(client, sni_name: str) -> list[dict]:
    rows, _err = client.list_with_error(SNI_EP)
    for s in rows or []:
        if isinstance(s, dict) and str(s.get("name", "")) == sni_name:
            return [m for m in (s.get("members") or []) if isinstance(m, dict)]
    return []


def _is_self_binding(usage: dict, policy: str, sni_name: str,
                     removed_member_ids: set, dead_sni=frozenset()) -> bool:
    """Is this certificate binding one THIS plan removes?

    Only three shapes qualify: the policy being deleted, an SNI member this
    plan already lists for removal, and any member of an SNI policy that goes
    whole (``dead_sni``). Everything else — another policy, the admin GUI, a
    member left in place — keeps the certificate.
    """
    kind = usage.get("kind")
    if kind == "server-policy":
        return str(usage.get("target") or "") == policy
    if kind == "sni" and str(usage.get("target") or "") in dead_sni:
        return True
    if kind == "sni":
        return (str(usage.get("target") or "") == sni_name
                and str(usage.get("sub_mkey") or "") in removed_member_ids)
    return False


def _tree_items(rows: list[dict], stage_of, kind_of, endpoint_of) -> list[dict]:
    """``spo_tree`` rows as plan items. ``n`` is the order that deletes them."""
    out = []
    for n, r in enumerate(rows):
        out.append(_item(stage_of(r["where"]), kind_of(r["where"]),
                         "%s %s" % (r["label"], r["mkey"]), DELETE if r["delete"] else KEEP,
                         r["reason"], mkey=r["mkey"], endpoint=endpoint_of(r["where"]),
                         where=r["where"], what=r["label"], n=n, holders=r["holders"],
                         id="%s|%s" % (r["where"], r["mkey"]),
                         users=["%s|%s" % u for u in r["users"]]))
    return out


def _created_by_satom(appliance) -> set:
    """``{(endpoint, name)}`` of the objects whose last create or delete in
    SATOM's change log of this device is a create that worked."""
    from ..models import ChangeHistory
    out: set = set()
    for ep, name, action in (
            ChangeHistory.query
            .filter(ChangeHistory.appliance_id == appliance.id, ChangeHistory.dry_run.is_(False),
                    ChangeHistory.error == "", ChangeHistory.sub_mkey == "",
                    ChangeHistory.action.in_(("create", "delete")))
            .order_by(ChangeHistory.id)
            .with_entities(ChangeHistory.endpoint, ChangeHistory.mkey, ChangeHistory.action)):
        (out.add if action == "create" else out.discard)((ep.removeprefix("fortiadc:"), name))
    return out


def _offer(appliance, items: list[dict]) -> None:
    """Take back from "delete" what is not surely this service's (see the
    module docstring): it stays, ``optional``, until it is ticked. What only
    such an object uses waits for it."""
    made = _created_by_satom(appliance)
    waits: set = set()
    for it in sorted((i for i in items if "n" in i and i["action"] == DELETE),
                     key=lambda i: i["n"]):
        cert = it["kind"] == "certificate"
        if not cert and not waits & set(it["users"]) and (
                it["where"] in OWN or (it["endpoint"], it["mkey"]) in made):
            continue
        waits.add(it["id"])
        it.update(action=KEEP, optional=True, reason=(
            "Only this service uses it. It would be deleted with its private key, which "
            "cannot be read back from the device." + it.pop("note", "") if cert else
            "Only this service uses it, but SATOM did not create it."
            if (it["endpoint"], it["mkey"]) not in made else
            "Only used by an object that stays unless you tick it."))


def _ticked(plan_dict: dict, also) -> str:
    """Turn the ticked objects into deletes; what is wrong with the ticks, or
    "". A tick is the ``id`` of an offered object, or its label."""
    offered = {i["id"]: i for i in plan_dict["items"] if i.get("optional")}
    by_label = {i["label"]: i for i in offered.values()}
    want = set()
    for tick in {str(t).strip() for t in also or ()} - {""}:
        it = offered.get(tick) or by_label.get(tick)
        if it is None:
            return "%s is not one of the objects this plan offers to delete." % tick
        want.add(it["id"])
    for key in want:
        stays = [offered[u]["label"] for u in offered[key]["users"]
                 if u in offered and u not in want]
        if stays:
            return "%s is still used by %s, which is not ticked." % (
                offered[key]["label"], ", ".join(stays))
        offered[key].update(action=DELETE, optional=False)
    return ""


def _fwb_stage(urn: str) -> str:
    if urn.startswith(T.FWB_SNI):
        return "sni"
    if urn.startswith("cmdb/system/certificate"):
        return "certificate"
    return "wpp" if urn.startswith("cmdb/waf/") else "policy"


def _fwb_kind(urn: str) -> str:
    if urn == T.FWB_SNI:
        return "sni-policy"
    if urn == T.FWB_LOCAL_CERT:
        return "certificate"
    return "wpp" if "/web-protection-profile." in urn else "dependency"


def _plan_fortiweb(appliance, policy: str, hostname: str) -> dict:
    from . import clone as _clone
    from . import cert_manager as _cm
    from . import exception_lifecycle as _exc
    from . import objform
    from ..clients.fortiweb import FortiWebClient

    items: list = []
    warnings: list = []
    aliases: set = set()

    client = FortiWebClient(appliance)

    rows, err = client.list_with_error(SERVER_POLICY_EP)
    pol = next((r for r in (rows or []) if isinstance(r, dict)
                and str(r.get("name", "")) == policy), None)
    if pol is None:
        return {"error": "server policy %r was not readable on %s (%s)"
                         % (policy, getattr(appliance, "name", "device"),
                            err or "not found")}
    sni_name = str(pol.get("sni-certificate") or "").strip()
    items.append(_item("policy", "server-policy", "Server policy %s" % policy,
                       DELETE, "", mkey=policy, endpoint=SERVER_POLICY_EP))

    # -- 1. SNI member surgery: only when a hostname is retired and the policy
    #       still serves other names. Otherwise it is one more object of the tree.
    members = _sni_members(client, sni_name) if sni_name else []
    aliases.update(str(m.get("domain") or "") for m in members)
    mine = [m for m in members if _covers(str(m.get("domain") or ""), hostname)]
    others = [m for m in members if m not in mine] if hostname else []
    removed_member_ids: set = set()
    if others:
        removed_member_ids = {str(m.get("id", "")) for m in mine}
        for m in mine:
            items.append(_item(
                "sni", "sni-member",
                "SNI %s — %s (%s)" % (sni_name, m.get("domain", ""),
                                      m.get("local-cert", "")),
                UNBIND, "the member that serves this hostname",
                mkey=sni_name, sub_mkey=str(m.get("id", "")),
                endpoint=SNI_MEMBERS_EP))
        other_certs = sorted({str(m.get("local-cert") or "") for m in others
                              if m.get("local-cert")})
        warnings.append(_warn(
            W_SNI_SHARED,
            "SNI policy %s still serves %d other domain(s) through %d "
            "certificate(s) (%s). The policy is KEPT; only the member for "
            "this hostname is removed."
            % (sni_name, len(others), len(other_certs),
               ", ".join(other_certs) or "no local-cert")))
        items.append(_item(
            "sni", "sni-policy", "SNI policy %s" % sni_name, KEEP,
            "still holds %d other member(s)" % len(others), mkey=sni_name,
            endpoint=SNI_EP,
            holders=[str(m.get("domain") or "") for m in others]))

    # -- 2. everything the policy reaches --------------------------------------
    tree = T.fortiweb_tree(
        _clone.ClientReader(client, memo=True), policy,
        spared={(T.FWB_SNI, sni_name)} if others else frozenset(),
        gone={"sni(%s) --> members(%s)" % (sni_name, i) for i in removed_member_ids})
    if tree["unread"]:
        warnings.append(_warn(
            W_READ_FAILED,
            "%s did not answer %d read(s) (%s): what is under them is not in this "
            "plan and stays on the device." % (
                getattr(appliance, "name", "the device"), len(tree["unread"]),
                "; ".join(tree["unread"][:3]))))
    found = [i for i in _tree_items(tree["rows"], _fwb_stage, _fwb_kind, objform.rest_path)
             if not (others and i["where"] == T.FWB_SNI and i["mkey"] == sni_name)]
    items += found

    # -- 3. certificates with a private key: a second, fail-closed question ----
    dead_sni = {i["mkey"] for i in found if i["where"] == T.FWB_SNI and i["action"] == DELETE}
    for it in [i for i in found if i["where"] == T.FWB_LOCAL_CERT]:
        cert_name = it["mkey"]
        row = _cert_row(getattr(appliance, "id", None), cert_name)
        it["store"] = getattr(row, "store", "") or "Local"
        names = _cert_names(row)
        aliases.update(names)
        if it["action"] != DELETE:
            continue
        complete, usage = _cm._enumerate_usage(client, appliance, cert_name)
        if not complete:
            it.update(action=KEEP, reason="a binder read failed, so SATOM could not confirm "
                                          "nothing else uses it")
            warnings.append(_warn(
                W_READ_FAILED,
                "Certificate %s was kept: a binding read on %s failed, so its "
                "other users could not be listed."
                % (cert_name, getattr(appliance, "name", "the device"))))
            continue
        remaining = [u for u in usage if not _is_self_binding(
            u, policy, sni_name, removed_member_ids, dead_sni)]
        if remaining:
            it.update(action=KEEP, reason="still bound elsewhere",
                      holders=[u.get("label", "") for u in remaining])
            continue
        it["note"] = _cert_note(names, hostname)

    # -- 4. carve-outs --------------------------------------------------------
    try:
        rep = _exc.on_server_policy_deleted(appliance.id, policy, apply=False)
    except Exception as exc:  # noqa: BLE001 — a DB preview never sinks the plan
        rep = None
        warnings.append(_warn(W_READ_FAILED,
                              "carve-out preview failed (%s)" % exc))
    for r in (rep or {}).get("to_delete", []):
        items.append(_item("exceptions", "carve-out",
                           "Carve-out #%s %s" % (r.get("id"), r.get("name") or ""),
                           DELETE, "bound to no other policy",
                           mkey=str(r.get("id") or "")))
    for r in (rep or {}).get("to_unbind", []):
        items.append(_item("exceptions", "carve-out",
                           "Carve-out #%s %s" % (r.get("id"), r.get("name") or ""),
                           UNBIND,
                           "still bound to %s" % ", ".join(r.get("remaining") or []),
                           mkey=str(r.get("id") or ""),
                           holders=list(r.get("remaining") or [])))

    return {"items": items, "warnings": warnings, "aliases": aliases | tree["names"],
            "addresses": tree["addresses"], "alone": tree["alone"]}


# --------------------------------------------------------------------------- #
#  FortiADC planning                                                            #
# --------------------------------------------------------------------------- #

def _adc_stage(table: str) -> str:
    if table.startswith("security_waf"):
        return "wpp"
    return ("certificate" if table.startswith("system_certificate")
            or table == "load_balance_client_ssl_profile" else "policy")


def _plan_fortiadc(appliance, vs_name: str, hostname: str) -> dict:
    """The box counts no users: its whole configuration is read once and every
    reference in it is followed (``spo_tree.fortiadc_tree``)."""
    from . import adc_config, cert_adc
    from ..clients import client_for

    warnings: list = []
    aliases: set = set()
    name = getattr(appliance, "name", "device")
    client = client_for(appliance)
    snap = adc_config.fetch(client)
    if vs_name not in snap.tables.get(ADC_VS, {}):
        return {"error": "virtual server %r was not found on %s" % (vs_name, name)}

    tree = T.fortiadc_tree(client, snap, vs_name)
    items = [_item("policy", "virtual-server", "Virtual server %s" % vs_name,
                   DELETE, "", mkey=vs_name, endpoint=ADC_VS)]
    items += _tree_items(tree["rows"], _adc_stage,
                         lambda t: ADC_KINDS.get(t, "dependency"), lambda t: t)
    if tree["held"]:
        warnings.append(_warn(
            W_STILL_NAMED,
            "%s is still named by %s: the FortiADC refuses to delete it until that "
            "is changed." % (vs_name, ", ".join(tree["held"])), blocking=True))
    for it in [i for i in items if i["kind"] == "certificate"]:
        row = _cert_row(getattr(appliance, "id", None), it["mkey"])
        it["store"] = getattr(row, "store", "") or "Local"
        names = _cert_names(row)
        aliases.update(names)
        if it["action"] != DELETE:
            continue
        # The configuration does not show the certificate of the admin page.
        complete, usage = cert_adc.enumerate_usage(client, it["mkey"])
        gui = [u["label"] for u in usage if u["label"].startswith("Admin GUI")]
        if gui or not complete:
            it.update(action=KEEP, holders=gui, reason="still bound elsewhere" if gui else
                      "a binder read failed, so SATOM could not confirm nothing else uses it")
            continue
        it["note"] = _cert_note(names, hostname)
    return {"items": items, "warnings": warnings, "aliases": aliases,
            "addresses": tree["addresses"], "alone": tree["alone"], "snap": snap}


def _gslb_names(appliance, policy: str, addresses) -> list[str]:
    """The names a FortiADC answers with the address of this service (GSLB), from
    SATOM's copy. Of every FortiADC: the ADOM of a FortiWeb shows none, and the
    warning names no device."""
    from ..models import Appliance
    from . import dns_tool, gslb, url_check
    addresses = {ip for ip in map(dns_tool.norm_ip, addresses) if ip}
    ids = {i for i, in Appliance.query.with_entities(Appliance.id).filter_by(kind="fortiadc")}
    source, names = "%s: %s" % (getattr(appliance, "name", ""), policy), set()
    for o in url_check._cached(ids, (gslb.SERVER + "/server_member",)):
        row = o.payload or {}
        mark = gslb.read_mark(row.get("description"))
        if (mark and mark["source"] == source) or dns_tool.norm_ip(row.get("ip")) in addresses:
            names.add(mark["name"] if mark else "a name that SATOM did not make")
    return sorted(names)


# --------------------------------------------------------------------------- #
#  Public API                                                                   #
# --------------------------------------------------------------------------- #

def plan(appliance, *, policy: str, hostname: str = "",
         include_dns: bool = True) -> dict:
    """The full decommission plan. Reads only — never touches a device."""
    kind = getattr(appliance, "kind", "fortiweb") or "fortiweb"
    policy = (policy or "").strip()
    hostname = _norm(hostname)
    if not policy:
        return {"ok": False, "error": "a policy / virtual server is required"}

    try:
        leg = (_plan_fortiadc(appliance, policy, hostname)
               if kind == "fortiadc" else
               _plan_fortiweb(appliance, policy, hostname))
    except Exception as exc:  # noqa: BLE001 — a failed plan is a refusal, not a 500
        return {"ok": False,
                "error": "could not build the plan on %s: %s"
                         % (getattr(appliance, "name", "device"), exc)}
    if leg.get("error"):
        return {"ok": False, "error": leg["error"]}

    items = list(leg["items"])
    warnings = list(leg["warnings"])
    _offer(appliance, items)
    led = _gslb_names(appliance, policy, leg.get("addresses") or ())
    if led:
        warnings.append(_warn(
            W_GSLB,
            "GSLB leads to this service or its address: %s. The FortiADC goes on giving this "
            "address to visitors. Take the site out first (app One name, several sites)."
            % ", ".join(led)))

    dns_note = ""
    if include_dns:
        from . import dns_providers
        aliases = {a for a in leg.get("aliases") or set() if a}
        if hostname:
            aliases.add(hostname)
        if not dns_providers.enabled_backends("dns"):
            dns_note = ("DNS: not done. No DNS backend is configured (Settings > DNS "
                        "Records), so no record is looked for or deleted.")
        elif not aliases:
            dns_note = ("DNS: not done. No name was given and the service names none, so "
                        "no record is looked for.")
        dns_items, dns_warn = _dns_items(
            hostname, aliases, dns_providers.enabled_backends("dns"),
            leg.get("addresses"), leg.get("alone", True))
        # DNS runs FIRST: the name must stop resolving before the VIP it points
        # at is freed. A record outliving its service is not cosmetic — the
        # address gets reused and the old name lands on a stranger.
        items = dns_items + items
        warnings = dns_warn + warnings

    order = {key: i for i, (key, _t) in enumerate(STAGES)}
    items.sort(key=lambda it: order.get(it["stage"], 99))

    out = {
        "ok": True,
        "target": {
            "appliance_id": getattr(appliance, "id", None),
            "appliance": getattr(appliance, "name", ""),
            "product": "FortiADC" if kind == "fortiadc" else "FortiWeb",
            "kind": kind,
            "policy": policy,
            "hostname": hostname,
        },
        "stages": [{"key": k, "title": t} for k, t in STAGES],
        "items": items,
        "warnings": warnings,
        "dns_note": dns_note,
        "counts": {
            DELETE: sum(1 for i in items if i["action"] == DELETE),
            UNBIND: sum(1 for i in items if i["action"] == UNBIND),
            KEEP: sum(1 for i in items if i["action"] == KEEP),
        },
    }
    out["optional"] = [{"id": i["id"], "label": i["label"], "why": i["reason"]}
                       for i in items if i.get("optional")]
    out["needs_acknowledge"] = bool(warnings)
    out["blocked"] = any(w.get("blocking") for w in warnings)
    out["fingerprint"] = fingerprint(out)
    return out


def apply(appliance, *, policy: str, hostname: str = "", include_dns: bool = True,
          confirm: str = "", acknowledge: bool = False, actor: str = "",
          also=()) -> dict:
    """Re-plan, verify the operator confirmed THIS plan, then execute it with the
    offered objects of ``also`` (ids or labels of ``optional``). The answer's ``backup`` says which vault entry holds what was deleted."""
    fresh = plan(appliance, policy=policy, hostname=hostname,
                 include_dns=include_dns)
    if not fresh.get("ok"):
        return fresh
    if not confirm:
        return {"ok": False, "code": 400, "plan": fresh,
                "error": "a confirmed plan fingerprint is required"}
    if confirm != fresh["fingerprint"]:
        return {"ok": False, "code": 409, "stale": True, "plan": fresh,
                "error": "the plan changed since you saw it — review it again "
                         "before confirming."}
    if fresh["blocked"]:
        return {"ok": False, "code": 409, "plan": fresh,
                "error": "this plan is blocked and cannot be acknowledged away."}
    if fresh["needs_acknowledge"] and not acknowledge:
        return {"ok": False, "code": 409, "plan": fresh, "needs_acknowledge": True,
                "error": "this plan carries warnings that need an explicit "
                         "acknowledgement."}
    if wrong := _ticked(fresh, also):
        return {"ok": False, "code": 409, "plan": fresh, "error": wrong}
    from . import change_freeze
    if frozen := change_freeze.write_refusal(appliance):
        return {"ok": False, "code": 409, "error": frozen}
    return _execute(appliance, fresh, actor=actor)


def _execute(appliance, plan_dict: dict, *, actor: str = "") -> dict:
    from . import cert_manager as _cm
    from . import device_verify
    from . import dns_providers
    from . import exception_lifecycle as _exc
    from . import policy_graph as _pg
    from .fortiweb_ops import FortiWebOps

    kind = plan_dict["target"]["kind"]
    policy = plan_dict["target"]["policy"]
    results: list = []

    def _rec(it, ok, error="", verify=None):
        row = {"stage": it["stage"], "kind": it["kind"],
               "label": it["label"], "action": it["action"],
               "ok": bool(ok), "error": str(error or "")}
        if verify is not None:
            row["verify"] = verify.get("verdict")
            row["verify_label"] = verify.get("label", "")
        results.append(row)

    def _op(res):
        return (bool(getattr(res, "ok", False)),
                res.get("error", "") if hasattr(res, "get") else "")

    def _adc_delete(it):
        """One FortiADC delete, verified by ABSENCE: the box acknowledging a
        delete of an object it keeps (still referenced) is a failed step, not
        "ok" — the decommission would otherwise report a service retired that
        is still there."""
        try:
            adc_client.delete(it["endpoint"], it["mkey"])
        except Exception as exc:  # noqa: BLE001
            _rec(it, False, exc)
            return
        v = device_verify.adc_after_write(appliance, adc_client, "delete",
                                          logical=it["endpoint"], mkey=it["mkey"])
        if device_verify.failed(v):
            _rec(it, False, device_verify.label(v), verify=v)
        else:
            _rec(it, True, verify=v)

    doing = [i for i in plan_dict["items"] if i["action"] in (DELETE, UNBIND)]
    stage = lambda key: [i for i in doing if i["stage"] == key]  # noqa: E731
    #: the objects under the policy, what names one before the one it names
    tree = sorted((i for i in doing if "n" in i), key=lambda i: i["n"])

    # ---- the copy that is kept: without it nothing is deleted --------------- #
    root = (ADC_VS if kind == "fortiadc" else T.FWB_POLICY, policy)
    keep = [root] + [(i["where"], i["mkey"]) for i in tree]
    keep += [(T.FWB_SNI, i["mkey"]) for i in doing if i["kind"] == "sni-member"]
    try:
        snap = None
        if kind == "fortiadc":
            from . import adc_config
            from ..clients import client_for
            snap = adc_config.fetch(client_for(appliance))
        backup = T.keep_copy(appliance, policy, list(dict.fromkeys(keep))[::-1],
                             by=actor, snap=snap)
    except Exception as exc:  # noqa: BLE001 — whatever it was, nothing is lost
        return {"ok": False, "results": [], "summary": _summary([]), "code": 502,
                "error": "nothing was deleted: the copy of what would be deleted could not "
                         "be kept (%s)" % (exc or type(exc).__name__)}

    # ---- DNS --------------------------------------------------------------- #
    backends = {b.id: b for b in dns_providers.enabled_backends("dns")}
    for it in stage("dns"):
        row = backends.get(it.get("backend_id"))
        if row is None:
            _rec(it, False, "backend is gone or no longer carries the DNS role")
            continue
        try:
            rec = dns_providers.DnsRecord.from_form(it.get("record") or {})
            rec.id = str((it.get("record") or {}).get("id") or it.get("mkey") or "")
            row.instance().delete_record(rec)
            _rec(it, True)
        except Exception as exc:  # noqa: BLE001
            _rec(it, False, exc)

    adc_client = None
    if kind == "fortiadc":
        from ..clients import client_for
        adc_client = client_for(appliance)
        root_item = next(i for i in doing if i["kind"] == "virtual-server")
        _adc_delete(root_item)
        if not results[-1]["ok"]:
            return {"ok": False, "results": results, "summary": _summary(results),
                    "backup": backup,
                    "error": "the virtual server did not delete — the rest of the plan "
                             "was not attempted."}
        for it in tree:
            if it["kind"] != "certificate":
                _adc_delete(it)
    else:
        ops = FortiWebOps(appliance)
        by_key = {(i["where"], i["mkey"]): i for i in tree if i["kind"] != "certificate"}
        cascade = _pg.execute_delete_plan(ops, {
            "root": policy, "to_keep": [],
            "to_delete": [(*key, i["what"]) for key, i in by_key.items()]}, dry_run=False)
        for r in cascade:
            it = by_key.get((r.get("urn"), r.get("mkey"))) or {}
            results.append({
                "stage": it.get("stage", "policy"), "kind": it.get("kind", "cascade"),
                "label": "%s %s" % (r.get("label", ""), r.get("mkey", "")),
                "action": r.get("action", ""),
                "ok": bool(r.get("ok")), "error": r.get("error", "")})
        if not any(r.get("urn") == "cmdb/server-policy/policy" and r.get("ok")
                   for r in cascade):
            # The policy still holds every reference below it. Continuing would
            # ask the box to delete objects it is right to refuse, and would
            # report those refusals as failures of this run.
            return {"ok": False, "results": results, "summary": _summary(results),
                    "backup": backup,
                    "error": "the server policy did not delete — the rest of "
                             "the plan was not attempted."}
        for it in [i for i in doing if i["kind"] == "sni-member"]:
            _rec(it, *_op(ops.delete(SNI_MEMBERS_EP, it["mkey"], sub_mkey=it["sub_mkey"],
                                     dry_run=False)))

    # ---- certificates with a private key ------------------------------------ #
    for it in [i for i in tree if i["kind"] == "certificate"]:
        # remove_device_certificate re-runs its own fail-closed binder check.
        # That is the point: by this line the policy is gone, so the check
        # runs against the state that matters, not the one we previewed.
        res = _cm.remove_device_certificate(
            appliance, it.get("store") or "Local", it["mkey"],
            dry_run=False, actor=actor)
        _rec(it, res.get("ok") and res.get("removed"), res.get("error", ""),
             verify=res.get("verify") if isinstance(res.get("verify"), dict) else None)

    # ---- carve-outs -------------------------------------------------------- #
    if stage("exceptions"):
        try:
            rep = _exc.on_server_policy_deleted(appliance.id, policy,
                                                author=actor, apply=True)
            results.append({"stage": "exceptions", "kind": "carve-out",
                            "label": rep.get("summary", ""), "action": DELETE,
                            "ok": True, "error": ""})
        except Exception as exc:  # noqa: BLE001
            results.append({"stage": "exceptions", "kind": "carve-out",
                            "label": "carve-out cascade", "action": DELETE,
                            "ok": False, "error": str(exc)})

    summary = _summary(results)
    return {"ok": summary["failed"] == 0, "results": results, "summary": summary,
            "backup": backup,
            "error": "" if summary["failed"] == 0
                     else "%d step(s) failed" % summary["failed"]}


def _summary(results: list) -> dict:
    return {"total": len(results),
            "ok": sum(1 for r in results if r["ok"]),
            "failed": sum(1 for r in results if not r["ok"])}


__all__ = ["plan", "apply", "fingerprint", "STAGES", "DELETE", "KEEP", "UNBIND",
           "W_SNI_SHARED", "W_ALIAS_FOREIGN",
           "W_READ_FAILED", "W_NO_DNS_BACKEND", "W_STILL_NAMED"]
