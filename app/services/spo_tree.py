"""Everything under a published service, and what of it goes when it is deleted.

A FortiWeb server policy or a FortiADC virtual server, read with the same walk
a clone uses (``clone.ClonePlanner`` / ``adc_clone.walk``), so what a clone
creates a delete can find. ``dns_decommission`` plans and executes with it.

One rule: an object goes only when EVERYTHING that names it goes. Who names it
is asked, never guessed:

* FortiWeb counts and names the users of each object itself (``q_ref``,
  ``q_ref_string``: exact on 8.0.8 for the 160 objects of the lab's fullest
  policies, custom images excepted). Not counted, not named in full or not
  answered = kept.
* FortiADC has no counter: the whole configuration is read once and every
  field of every object that names another one is followed. A table outside
  that map which merely mentions the name also keeps the object.

What only this service uses is not yet deleted: ``dns_decommission`` offers what
SATOM did not create, and every certificate, for a tick of its own.

Never deleted, whoever uses them: predefined objects, and the kinds of
:data:`FWB_KEPT` / :data:`ADC_KEPT` -- users and authentication servers, log
servers, addresses, tags and connectors belong to the device, not to one
service.
"""
from __future__ import annotations

import io
import re
import time
import zipfile

from . import policy_graph

#: What a FortiWeb service may take with it, beside ``policy_graph._DELETABLE``.
FWB_FAMILIES = ("cmdb/waf/", "cmdb/system/certificate.", "cmdb/system/replacemsg")
FWB_ALSO = frozenset({
    "cmdb/server-policy/service.custom",
    "cmdb/server-policy/pattern.custom-data-type",
    "cmdb/server-policy/pattern.threat-score-profile",
    "cmdb/log/trigger-policy",
})
FWB_KEPT = "users, log servers, tags and connectors belong to the device"
FWB_LOCAL_CERT = "cmdb/system/certificate.local"
FWB_SNI = "cmdb/system/certificate.sni"
FWB_VIP = "cmdb/system/vip"
FWB_POLICY = "cmdb/server-policy/policy"

ADC_KEPT_PREFIXES = ("user_", "log_", "system_address", "system_isp_address", "system_schedule",
                     "endpoint_control_", "global_")
ADC_KEPT = "users, log servers, addresses, schedules and tags belong to the device"
#: How long a FortiWeb may take to show a change in its own backup (8.0.8).
SETTLE_S = 20


def _row(where: str, name: str, label: str, delete: bool, reason: str, holders=(),
         users=()) -> dict:
    """``where``: the FortiWeb urn or the FortiADC table. ``users``: the
    ``(where, name)`` of this tree that name it, the service itself left out."""
    return {"where": where, "mkey": name, "label": label, "delete": delete, "reason": reason,
            "holders": list(holders), "users": sorted(users)}


# --------------------------------------------------------------------------- #
#  FortiWeb                                                                    #
# --------------------------------------------------------------------------- #
def _short(urn: str) -> str:
    """``cmdb/waf/url-access.url-access-rule`` -> ``url-access-rule``, the word
    ``q_ref_string`` uses."""
    return re.split(r"[/.]", urn)[-1]


def _holder(line: str) -> tuple[str, str]:
    """``rule(dx-ca) --> filter(1)`` -> ``("rule", "dx-ca")``."""
    m = re.match(r"\s*([^()]+?)\s*\((.*)\)\s*\Z", line.split(" --> ")[0])
    return (m.group(1), m.group(2)) if m else ("", "")


def _may_go(urn: str) -> bool:
    return (urn in policy_graph._DELETABLE or urn in FWB_ALSO
            or urn.startswith(FWB_FAMILIES))


def fortiweb_tree(reader, policy: str, *, spared=frozenset(), gone=frozenset()) -> dict:
    """``{"rows", "addresses", "alone", "names", "unread"}`` (``alone``: no other
    service answers on the addresses). Rows that go come first,
    in the order that works: what names an object before the object.

    ``spared``: ``{(urn, name)}`` that stays whatever its users say.
    ``gone``: ``q_ref_string`` lines this plan removes by itself (one member of
    an SNI policy that stays)."""
    from . import clone
    planner = clone.ClonePlanner(reader, reader)
    items = planner.collect(clone.ROOT_SERVER_POLICY, policy)
    root = (FWB_POLICY, policy)
    inside: dict = {}
    for p_urn, p_name, _via, urn, name in planner.edges:
        inside.setdefault((urn, name), set()).add((p_urn, p_name))

    kept, cand = [], {}
    for it in items:
        key = (it.urn, it.mkey)
        if it.kind != "object" or key == root or key in cand or not it.payload:
            continue
        if it.factory:
            continue                    # nobody expects those to go: not worth a line
        if key in spared or not _may_go(it.urn):
            kept.append(_row(*key, it.label, False,
                             "" if key in spared else FWB_KEPT))
            continue
        try:
            count, holders, status, err = reader.client.cmdb_refcount(
                it.urn.removeprefix("cmdb/"), it.mkey)
        except Exception as exc:  # noqa: BLE001 -- unanswered is an answer: kept
            count, holders, status, err = 0, [], "error", str(exc)
        cand[key] = {"label": it.label, "count": count, "status": status, "err": err,
                     "holders": [h for h in holders if h not in gone],
                     "named": len(holders)}

    # A firmware that does not count users: the older rule (no other policy
    # reaches it) for the kinds it was written for, "kept" for the rest.
    old: set = set()
    if any(c["status"] == "unsupported" and k[0] in policy_graph._DELETABLE
           for k, c in cand.items()):
        old = {(u, n) for u, n, _l in
               policy_graph.plan_cascade_delete(reader, policy)["to_delete"]}

    def why_kept(key, c, going) -> str:
        if c["status"] == "unsupported":
            return "" if key in old else "this firmware does not report who uses it"
        if c["status"] != "ok":
            return "the device did not say who uses it (%s)" % (c["err"] or "no answer")
        if c["named"]:
            if c["named"] < c["count"]:
                return "used by %d objects, and the device names only %d" % (c["count"],
                                                                              c["named"])
            return "still used" if any(_holder(h) not in going for h in c["holders"]) else ""
        if not c["count"]:
            return "the device does not count who uses it"
        return ("" if c["count"] <= len(inside.get(key, ())) and inside[key] <= {root, *cand}
                else "used by %d objects, which the device does not name" % c["count"])

    # Start from "everything goes" and take back what somebody else uses, until
    # nothing changes: what a kept object names is then kept too.
    go = set(cand)
    reason: dict = {}
    while True:
        words = {(_short(u), n) for u, n in go | {root}}
        back = {k: r for k in go if (r := why_kept(k, cand[k], words))}
        back.update({k: "still used" for k in go - set(back)
                     if not cand[k]["named"] and inside.get(k, set()) - go - {root}})
        if not back:
            break
        reason.update(back)
        go -= set(back)
    kept += [_row(*k, cand[k]["label"], False, reason[k], [
        h for h in cand[k]["holders"] if _holder(h) not in words]) for k in cand if k not in go]

    rows, placed, left = [], {root}, [k for k in cand if k in go]
    while left:
        ready = [k for k in left if not (inside.get(k, set()) & set(left)) - {k}] or left[:]
        rows += [_row(*k, cand[k]["label"], True, "used only by this service",
                      users=inside.get(k, set()) - {root}) for k in ready]
        placed.update(ready)
        left = [k for k in left if k not in placed]
    return {"rows": rows + kept, "alone": not any(r["where"] == FWB_VIP for r in kept),
            "addresses": {str(it.payload.get("vip") or "").split("/")[0] for it in items
                          if it.urn == FWB_VIP} - {"", "0.0.0.0"},
            "names": {str(it.payload.get("domain") or "") for it in items
                      if it.urn.startswith(FWB_SNI) and it.kind == "subrow"} - {""},
            "unread": list(reader.failures)}


def cli_blocks(package: bytes, rows: list[tuple[str, str]],
               vdom: str = "root") -> dict[tuple[str, str], str]:
    """``{(urn, name): its CLI block}`` for the *rows* that are in the box's own
    backup or in its ``show full-configuration``. A row may name the CLI path
    itself instead of the urn. ``vdom``: the ADOM of the service; another one may
    hold other objects under the same names."""
    from . import fwb_config_package as pkg
    want = {(re.sub(r"[/.]", " ", u.removeprefix("cmdb/")), n): (u, n) for u, n in rows}
    found: dict[tuple[str, str], str] = {}
    try:
        sections = pkg.package_sections(package)
    except pkg.PackageError:
        if not package.startswith(b"config ") or package.startswith(b"config global"):
            raise
        # a FortiADC without ADOMs: its dump has no "config global" around it
        sections = {vdom: package.decode("utf-8", "replace").splitlines()}
    for body in ([sections[d] for d in ("global", vdom) if d in sections] if vdom in sections
                 else sections.values()):
        path, block, key = "", [], None
        for line, inside in zip(body, pkg._continuations(body)):
            if not inside and line.startswith("config "):
                path = " ".join(line[7:].split())
            elif not inside and line.startswith("  edit "):
                name = line[7:].strip()
                key = want.get((path, name[1:-1].replace('\\"', '"') if name[:1] == '"'
                                else name))
                block = []
            if key is not None:
                block.append(line)
                if not inside and line.rstrip() == "  next":
                    found[key] = "\n".join(["config " + path, *block, "end"])
                    key = None
    return found


def fortiweb_text(package: bytes, rows: list[tuple[str, str]],
                  vdom: str = "root") -> tuple[str, list[str]]:
    """The blocks of *rows* in the order given, and the names that were not there."""
    found = cli_blocks(package, rows, vdom)
    return ("\n".join(found[k] for k in dict.fromkeys(rows) if k in found),
            [n for u, n in rows if (u, n) not in found])


def fortiweb_names(package: bytes, vdom: str = "root") -> dict[str, set[str]]:
    """``{object name: its tables}`` of the box's own backup, for the ADOM *vdom*."""
    from . import fwb_config_package as pkg
    out: dict[str, set[str]] = {}
    sections = pkg.package_sections(package)
    for body in ([sections[d] for d in ("global", vdom) if d in sections] if vdom in sections
                 else sections.values()):
        path = ""
        for line, inside in zip(body, pkg._continuations(body)):
            if inside:
                continue
            if line.startswith("config "):
                path = " ".join(line[7:].split())
            elif line.startswith("  edit "):
                out.setdefault(line[7:].strip().strip('"').replace('\\"', '"'), set()).add(path)
    return out


# --------------------------------------------------------------------------- #
#  FortiADC                                                                    #
# --------------------------------------------------------------------------- #
def _mentions(node, names: set) -> set:
    out = {v for values in node.fields.values() for v in values if v in names}
    for rows in node.children.values():
        for row in rows.values():
            out |= _mentions(row, names)
    return out


def fortiadc_tree(client, snap, service: str) -> dict:
    """Like :func:`fortiweb_tree`; ``client`` is asked which objects the box
    calls predefined. ``held``: who names the virtual server itself."""
    from . import adc_clone as A
    from .adc_config import refs
    items = A.walk(snap, [service])[::-1]           # what names an object, first
    names = {it.name for it in items}
    users: dict = {}
    for table, rows in snap.tables.items():
        for name, node in rows.items():
            for target in A._named(snap, table, node):
                users.setdefault(target, set()).add((table, name))
            if table not in refs():                 # not on the map: any mention counts
                for n in _mentions(node, names):
                    for it in items:
                        if it.name == n and it.table != table:
                            users.setdefault((it.table, n), set()).add((table, name))

    listed: dict = {}

    def factory(table: str, name: str):
        """True / False, or None when the box does not say."""
        if table not in listed:
            try:
                got, err = client.list_with_error(table)
            except Exception as exc:  # noqa: BLE001
                got, err = None, str(exc)
            listed[table] = None if err or got is None else {
                str(r.get("mkey") or r.get("name")): r for r in got if isinstance(r, dict)}
        rows = listed[table]
        if rows is None or name not in rows:
            return None
        return str(rows[name].get("_nondeletable") or "0") != "0"

    rows, kept, going = [], [], {(A.VS, service)}
    for it in items:
        key = (it.table, it.name)
        if it.table in A.PLACE or key == (A.VS, service):
            continue
        label = A.label(it.table)
        others = sorted(users.get(key, set()) - going)
        fixed = factory(*key)
        if fixed:
            continue
        if it.table.startswith(ADC_KEPT_PREFIXES):
            kept.append(_row(*key, label, False, ADC_KEPT))
        elif others:
            kept.append(_row(*key, label, False, "still used",
                             ["%s %s" % (A.label(t), n) for t, n in others]))
        elif fixed is None:
            kept.append(_row(*key, label, False, "the device did not say whether it is "
                                                 "predefined"))
        else:
            going.add(key)
            rows.append(_row(*key, label, True, "used only by this service",
                             users=users.get(key, set()) - {(A.VS, service)}))
    vs = snap.tables[A.VS][service].fields
    mine = {v for f in ("ip", "ip6") for v in vs.get(f, [])} - {"", "0.0.0.0", "::"}
    return {"rows": rows + kept, "names": set(), "addresses": mine,
            "alone": not any(mine & {v for f in ("ip", "ip6") for v in n.fields.get(f, [])}
                             for name, n in snap.tables[A.VS].items() if name != service),
            "held": ["%s %s" % (A.label(t), n)
                     for t, n in sorted(users.get((A.VS, service), ()))], "unread": []}


def fortiadc_text(snap, rows: list[tuple[str, str]]) -> tuple[str, list[str], dict]:
    """``(CLI blocks, names not written, {folder/file: content})``."""
    from . import adc_clone as A
    out, missing, files = [], [], {}
    for table, name in rows:
        node = snap.tables.get(table, {}).get(name)
        try:
            if node is None:
                raise A.CloneError("not in the configuration")
            out += A.block(snap.paths[table], node, name)
        except A.CloneError:
            missing.append(name)
            continue
        folder = A.FILES[table].folder if table in A.FILES else ""
        for fname, data in A.files_of(snap, table, node):
            if data:
                files["%s/%s" % (folder, fname)] = data
    return "\n".join(out), missing, files


# --------------------------------------------------------------------------- #
#  The copy that is kept                                                       #
# --------------------------------------------------------------------------- #
def keep_copy(appliance, service: str, rows: list[tuple[str, str]], *, by: str,
              snap=None, verb: str = "deleted") -> dict:
    """Store the objects about to be deleted (or *verb*: "changed") as CLI text, in the order that
    creates them again, with the device's backups. Raises when it cannot: a
    service whose copy could not be kept is not deleted.

    ``rows``: ``[(urn or table, name)]``, what is used before what uses it."""
    from . import backup
    files: dict = {}
    if getattr(appliance, "kind", "") == "fortiadc":
        text, missing, files = fortiadc_text(snap, rows)
    else:
        client = appliance.build_client(timeout=120)
        vdom = getattr(appliance, "vdom", None) or "root"
        text, missing = fortiweb_text(backup.cli_backup(client)[0], rows, vdom)
        if missing:             # the box writes a change to its file some seconds later
            time.sleep(SETTLE_S)
            text, missing = fortiweb_text(backup.cli_backup(client)[0], rows, vdom)
    if not text:
        raise RuntimeError("none of its objects is in the configuration the device answered")
    head = ("#config of %s, %s on %s with SATOM on %s by %s\n"
            "# To create it again, paste these lines in the CLI of the device, in this order.\n"
            % (service, verb, appliance.name, time.strftime("%Y-%m-%d %H:%M:%S"), by or "-"))
    if missing:
        head += "# Not in this copy: %s\n" % ", ".join(missing)
    if files:
        head += "# The files next to this text are uploaded in the pages of the device first.\n"
    blob = (head + text + "\n").encode()
    name = "%s_%s_%s.conf" % (re.sub(r"[^\w.-]+", "_", service),
                              time.strftime("%Y%m%d_%H%M%S"), verb)
    if files:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(name, blob)
            for path, content in files.items():
                z.writestr(path, content)
        blob, name = buf.getvalue(), name[:-5] + ".zip"
    cb = backup.store_bytes(
        appliance_id=appliance.id, appliance_name=appliance.name or "", data=blob, filename=name,
        created_by=by,
        note=("%s service %s: %d object(s) as CLI text, to create them again. Not a "
              "configuration the device can restore."
              % (verb.capitalize(), service, len(rows) - len(missing)))[:500])
    return {"id": cb.id, "filename": cb.filename, "objects": len(rows) - len(missing),
            "missing": missing}


__all__ = ["fortiweb_tree", "fortiadc_tree", "cli_blocks", "fortiweb_text", "fortiadc_text", "keep_copy"]
