"""The full tree of one published service, in two forms: text and CLI code.

A FortiWeb server policy or a FortiADC virtual server with everything it uses,
followed with the walk a clone makes (``config_compare.collect_tree`` /
``adc_config.refs``), so what a copy would take is what the page shows. The code
is cut out of the device's own configuration (``spo_tree``) and has a block for
every object of the tree (:func:`_codes`). Read only. No secret leaves here:
passwords and keys are replaced in both forms.

Above the tree stand address, certificate, backend and protection, each always
there: a service without one of them says so (:func:`_brief`). What the walk
does not follow is looked for in the device's own file (:func:`_unfollowed`).
"""
from __future__ import annotations

import base64
import json
import logging
import re
import shlex
import time
from datetime import datetime

from . import adc_clone, adc_config, inspector, spo_tree
from .fwb_config_package import _continuations

logger = logging.getLogger(__name__)

HIDDEN = "(hidden)"
#: Rows of one table the short tree still lists one by one.
SHORT_ROWS = 8
MAX_VALUE = 160
_NOISE = re.compile(r"^(name|mkey|<NO\.>|_.*|sz_.*|can_.*|q_.*)$|_val$")
#: What the short tree says of an object beside its name.
_WHERE = ("vip", "vip6", "ip", "ip6", "fqdn", "port", "issued to", "valid until")
_ANY = ("0.0.0.0", "0.0.0.0/0", "::", "::/0", "0")
_SWITCH = ("enable", "disable", "yes", "no", "0")
_S = "cmdb/server-policy/"
_VSERVER, _VIP, _POOL = _S + "vserver", "cmdb/system/vip", _S + "server-pool"
_IFACE, _CERT = "cmdb/system/interface", "cmdb/system/certificate.local"
_LETSENCRYPT = "cmdb/system/certificate.letsencrypt"
#: The device's word for a backend is not the one people look for.
_BACKEND = "Backend server"
_TABLES = {"Real Servers (members)": _BACKEND, "Pool Member": _BACKEND}


class TreeError(RuntimeError):
    """The tree cannot be shown; the text is for the operator."""


def _node(kind: str, name: str, fields: dict, *, key=None, mark: str = "") -> dict:
    """``rows``: ``[(table, node)]``. ``key``: ``(urn or table, name)`` of an
    object, None for a row of one."""
    return {"kind": kind, "name": name, "fields": fields, "key": key, "mark": mark,
            "rows": [], "children": []}


def _value(name: str, value: str) -> str:
    if value not in _SWITCH and (adc_clone._is_secret(name) or value.startswith("ENC ")):
        return HIDDEN
    flat = " ".join(value.split())
    return flat if len(flat) <= MAX_VALUE else "%s… (%d characters)" % (flat[:MAX_VALUE], len(value))


def _fields(values: dict) -> dict:
    return {k: _value(k, v) for k, v in values.items() if v and not _NOISE.search(k)}


def _row_name(fields: dict) -> str:
    """What tells a row from its neighbours: its address, else its first values."""
    host = fields.get("ip") or fields.get("domain")
    if host and fields.get("port"):
        return "%s:%s" % (host, fields["port"])
    said = [(k, v) for k, v in fields.items() if v not in _SWITCH and v != HIDDEN]
    return ", ".join("%s %s" % (k, v[:60]) for k, v in said[:3])


# --------------------------------------------------------------------------- #
#  Reading                                                                     #
# --------------------------------------------------------------------------- #
def _fortiweb(appliance, name: str) -> tuple[dict, tuple[str, str], list[str]]:
    from . import backup, clone
    from . import config_compare as cc
    client = appliance.build_client(timeout=60)
    reader = clone.ClientReader(client, memo=True)
    tree, err = cc.collect_tree(reader, name)
    if err:
        raise TreeError(err)
    if not tree:
        raise TreeError("; ".join(reader.failures[:3])
                        or "%s has no server policy named %s" % (appliance.name, name))

    def interface(port: str) -> dict:
        row = next(iter(reader.get_raw(_IFACE, port)), {})
        return _node("Interface", port, _fields({k: row.get(k) for k in ("ip", "ip6")}),
                     key=(_IFACE, port), mark="of the device")

    def convert(src: dict) -> dict:
        it = src["item"]
        mark = ("predefined" if it.factory else "" if it.payload
                else "the device does not show it" if it.urn in clone._REST_UNREACHABLE
                else "not read" if reader.failures else "not found on the device")
        out = _node("Certificate" if it.urn == _CERT else it.label, it.mkey,
                    _fields(cc._fields(it.payload)), key=(it.urn, it.mkey), mark=mark)
        holders = [(it.payload, out)]
        for row in src["subrows"]:
            fields = _fields(cc._fields(row.payload))
            named = str((row.payload or {}).get("name") or "")
            node = _node("", named or _row_name(fields), fields)
            table = row.label.split(" · ")[-1]
            out["rows"].append((_TABLES.get(table, table), node))
            holders.append((row.payload, node))
        if it.urn in (_VSERVER, _VIP):
            for payload, n in holders:
                port = (payload or {}).get("interface")
                if port:
                    n["children"].append(interface(port))
        done = set()
        for edge in src["children"]:
            key = (edge["node"]["item"].urn, edge["node"]["item"].mkey)
            if (edge["via"], key) in done:      # one edge per row that names it
                continue
            done.add((edge["via"], key))
            child = convert(edge["node"])
            mine = [n for payload, n in holders
                    if key[1] in clone.referenced_names(payload or {}, edge["via"])] or [out]
            for n in mine:
                if key not in [c["key"] for c in n["children"]]:
                    n["children"].append(child)
        return out

    root = convert(tree)
    # The pages of a replacement message group are many and rarely the question.
    root["children"].sort(key=lambda n: "replacemsg" in n["key"][0])
    notes = ["The device did not answer everything, parts may be missing: "
             + "; ".join(reader.failures[:5])] if reader.failures else []
    try:
        blob, vdom = backup.cli_backup(client)[0], appliance.vdom or "root"
        order = _order(root)
        small = spo_tree.cli_blocks(blob, [k for k in order if k[0] != _IFACE], vdom)
    except Exception as exc:  # noqa: BLE001 -- the tree is good without the code
        return root, ("", ""), notes + ["The device did not give its configuration, so there is no "
                                  "code: %s" % str(exc)[:200]]
    code = "\n".join(small.values())
    pems = {("cmdb " + path, name): body for path, name, body in re.findall(
        r'^config (system certificate \S+)\n  edit "?(.+?)"?\n(.*?)^  next$', code, re.M | re.S)}
    for n in _nodes(root):
        if n["key"] and "/certificate." in n["key"][0]:
            pem = pems.get((re.sub(r"[/.]", " ", n["key"][0]), n["key"][1]), "")
            n["fields"].update(_facts(pem.encode()))
    root["unfollowed"] = _unfollowed(code, spo_tree.fortiweb_names(blob, vdom), order)
    return root, _codes(appliance, root, small, {k: k for k in order}), notes


def _fortiadc(appliance, name: str) -> tuple[dict, tuple[str, str], list[str]]:
    snap = adc_config.fetch(appliance.build_client(timeout=60))
    if name not in snap.tables.get(adc_clone.VS, {}):
        raise TreeError("%s has no virtual server named %s" % (appliance.name, name))
    made: dict = {}

    def fill(out: dict, table: str, node) -> dict:
        own = adc_config.Node(node.name, node.fields)
        out["children"] = [visit(t, n) for t, n in adc_clone._named(snap, table, own)]
        for ctable, rows in node.children.items():
            sub = "%s_child_%s" % (table, adc_config.logical(ctable))
            for rid, row in rows.items():
                fields = _fields({k: " ".join(v) for k, v in row.fields.items()})
                title = adc_config.title(ctable)
                out["rows"].append((_TABLES.get(title, title), fill(
                    _node("", " · ".join(filter(None, (rid, _row_name(fields)))), fields),
                    sub, row)))
        return out

    def visit(table: str, oname: str) -> dict:
        key = (table, oname)
        if key not in made:
            node = snap.tables[table][oname]
            place = table in adc_clone.PLACE            # of the device, not of the service
            made[key] = _node(adc_clone.label(table), oname, {} if place else _fields(
                {k: " ".join(v) for k, v in node.fields.items()}), key=key,
                mark="of the device" if place else "")
            if table.startswith("system_certificate") and table in adc_clone.FILES:
                for fname, data in adc_clone.files_of(snap, table, node):
                    if not fname.endswith(".key"):
                        made[key]["fields"].update(_facts(data or b""))
            if not place:
                fill(made[key], table, node)
        return made[key]

    root = visit(adc_clone.VS, name)
    order, small = _order(root), {}
    for k in order:
        if k[0] not in adc_clone.PLACE:
            text = spo_tree.fortiadc_text(snap, [k])[0]
            if text:
                small[k] = text
    return root, _codes(appliance, root, small, {k: (snap.paths[k[0]], k[1]) for k in order}), []


def _nodes(root: dict, stop=lambda n: False):
    """Every node once, the ones *stop* names and what hangs from them left out."""
    seen, todo = set(), [root]
    while todo:
        n = todo.pop(0)
        if id(n) in seen or stop(n):
            continue
        seen.add(id(n))
        yield n
        todo += [r for _t, r in n["rows"]] + n["children"]


def _facts(data: bytes) -> dict:
    """Who a certificate is: the names it is for, who signed it and until when."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    _before, pem, after = data.partition(b"-----BEGIN CERTIFICATE-----")
    try:
        # decoded here: the PEM reader refuses padding that the devices accept
        cert = x509.load_der_x509_certificate(
            base64.b64decode(after.split(b"-----")[0]) if pem else data)
    except ValueError:
        return {}

    def cn(name):
        got = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return str(got[0].value) if got else name.rfc4514_string()
    try:
        names = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except (x509.ExtensionNotFound, ValueError):
        names = []
    return {"issued to": cn(cert.subject), "names": ", ".join(names), "issued by": cn(cert.issuer),
            "valid until": cert.not_valid_after_utc.strftime("%Y-%m-%d")}


def _unfollowed(code: str, names: dict, order: list) -> list[str]:
    """What the configuration of these objects names and the tree does not have.
    The walk knows the fields it follows; this looks at the file, whatever the field is."""
    have = {(re.sub(r"[/.]", " ", u.removeprefix("cmdb/")), n) for u, n in order}
    out, table, owner = {}, "", ""
    lines = code.split("\n")
    for line, inside in zip(lines, _continuations(lines)):
        if inside:
            continue
        if line.startswith("config "):
            table = line[7:]
        elif line.startswith("  edit "):
            owner = line[7:].strip('"')
        elif (m := re.match(r"\s+set (\S+) (.+)", line)):
            try:
                words = shlex.split(m[2])
            except ValueError:              # a text over several lines
                continue
            for w in words:
                kinds = names.get(w, ())
                if kinds and not w.isdigit() and w not in _SWITCH \
                        and not any((k, w) in have for k in kinds):
                    out['%s "%s": %s %s' % (table, owner, m[1], w)] = None
    return list(out)


# --------------------------------------------------------------------------- #
#  In short                                                                    #
# --------------------------------------------------------------------------- #
def _cert_line(n: dict) -> str:
    f = n["fields"]
    if not f.get("valid until"):
        return n["name"] + " (its dates could not be read)"
    late = " (EXPIRED)" if f["valid until"] < time.strftime("%Y-%m-%d") else ""
    return "%s, for %s, valid until %s%s" % (
        n["name"], f.get("names") or f["issued to"], f["valid until"], late)


def _pool_line(n: dict, servers: list[str], health: list[str]) -> str:
    return "%s (pool %s, %s)" % (", ".join(servers) or "no server", n["name"],
                                 "health check " + ", ".join(health) if health else "no health check")


def _server(fields: dict, port: str) -> str:
    host = next((fields[k] for k in ("ip", "ip6", "domain", "fqdn")
                 if fields.get(k, "::") not in _ANY), "?")
    state = fields.get("state") or fields.get("status") or "enable"
    return "%s%s%s" % ("[%s]" % host if ":" in host else host, ":" + port if port else "",
                       "" if state == "enable" else " [%s]" % state)


def _brief_fortiweb(root: dict) -> dict:
    f, kids = root["fields"], root["children"]
    addresses = [n["fields"][k].split("/")[0] for v in kids if v["key"][0] == _VSERVER
                 for _t, row in v["rows"] for n in row["children"] for k in ("vip", "vip6", "ip", "ip6")
                 if n["fields"].get(k, "::/0") not in _ANY
                 and (n["key"][0] == _VIP or row["fields"].get("use-interface-ip") == "enable")]
    ports = {n["name"]: n["fields"].get("port", "?") for n in kids
             if n["key"][0].startswith(_S + "service.")}
    listens = ["%s %s" % (proto, ports.get(f[k], f[k]))
               for k, proto in (("service", "HTTP"), ("https-service", "HTTPS")) if f.get(k)]
    side = ("cmdb/waf/", _POOL, _S + "http-content-routing-policy", "cmdb/system/replacemsg")
    certs = [_cert_line(n) for n in _nodes(root, lambda n: bool(n["key"]) and n["key"][0].startswith(side))
             if n["key"] and n["key"][0] in (_CERT, _LETSENCRYPT)]
    pools = [_pool_line(n, [_server(r["fields"], r["fields"].get("port", ""))
                            for t, r in n["rows"] if t == _BACKEND],
                        [c["name"] for c in n["children"] if c["key"][0] == _S + "health"])
             for n in _nodes(root, lambda n: bool(n["key"]) and n["key"][0].startswith("cmdb/waf/"))
             if n["key"] and n["key"][0] == _POOL]
    wpp = [n["name"] for n in kids if n["key"][0].startswith("cmdb/waf/web-protection-profile")]
    watch = " (only watches, does not block)" if wpp and f.get("monitor-mode") == "enable" else ""
    return {"address": addresses, "ports": listens, "tls": f.get("ssl") == "enable", "certs": certs,
            "no_tls": "none, this service does not use HTTPS",
            "pools": pools, "protection": [w + watch for w in wpp]}


def _brief_fortiadc(root: dict) -> dict:
    f = root["fields"]
    certs = [_cert_line(n) for p in root["children"]
             if p["key"][0] == "load_balance_client_ssl_profile"
             for g in p["children"] if g["key"][0] == "system_certificate_local_cert_group"
             for n in _nodes(g) if n["key"] and n["key"][0] == adc_clone.CERT]
    pools = []
    for n in _nodes(root):
        if n["key"] and n["key"][0] == "load_balance_pool":
            servers = [_server({**c["fields"], "state": r["fields"].get("status", "")
                                if r["fields"].get("status") != "enable" else c["fields"].get("status", "")},
                               r["fields"].get("pool_member_service_port", ""))
                       for t, r in n["rows"] if t == _BACKEND for c in r["children"]
                       if c["key"][0] == "load_balance_real_server"]
            pools.append(_pool_line(n, servers, [c["name"] for c in n["children"]
                                                 if c["key"][0] == "system_health_check"]))
    return {"address": [f[k] for k in ("ip", "ip6") if f.get(k, "::") not in _ANY],
            "ports": ["port " + f["port"]] if f.get("port") else [],
            "tls": any(c["key"][0] == "load_balance_client_ssl_profile" for c in root["children"]),
            "no_tls": "none, this virtual server does not decrypt HTTPS",
            "certs": certs, "pools": pools,
            "protection": [c["name"] for c in root["children"] if c["key"][0] == "security_waf_profile"]}


def _brief(root: dict, kind: str) -> str:
    """Four lines that are always there: a part the service does not have is said."""
    b = (_brief_fortiadc if kind == "fortiadc" else _brief_fortiweb)(root)
    rows = (("Address", [", ".join((b["address"] or ["none"]) + b["ports"])]),
            ("Certificate", b["certs"] or ["none, and HTTPS is on: assign one" if b["tls"]
                                           else b["no_tls"]]),
            ("Backend", b["pools"] or ["none, this service sends to no server pool"]),
            ("Protection", b["protection"] or ["none, no web protection profile"]))
    return "\n".join("%-13s%s" % (title + ":" if not i else "", text)
                     for title, texts in rows for i, text in enumerate(dict.fromkeys(texts)))


def _order(root: dict) -> list[tuple[str, str]]:
    """Every object once, what is used before what uses it."""
    out: dict = {}

    def visit(n):
        if n["key"] in out:
            return
        for c in n["children"] + [r for _t, r in n["rows"]]:
            visit(c)
        if n["key"]:
            out.setdefault(n["key"])
    visit(root)
    return list(out)


# --------------------------------------------------------------------------- #
#  The two forms                                                               #
# --------------------------------------------------------------------------- #
def draw(root: dict, full: bool) -> str:
    """The tree as text. ``full``: with every parameter and every row."""
    seen: set = set()

    def one(n: dict, table: str = "") -> dict:
        label = ": ".join(filter(None, (n["kind"] or table, n["name"])))
        at = [] if full else ["%s %s" % (k, n["fields"][k]) for k in _WHERE
                              if n["key"] and n["fields"].get(k, "0") not in _ANY]
        if at:
            label += "  [%s]" % ", ".join(at)
        if n["mark"]:
            label += "  (%s)" % n["mark"]
        inside = n["children"] or n["rows"] or (full and n["fields"])
        if n["key"] in seen and inside:
            return {"label": label + "  (shown above)"}
        if n["key"]:
            seen.add(n["key"])
        kids = [{"label": "%s = %s" % kv} for kv in n["fields"].items()] if full else []
        tables: dict = {}
        for t, row in n["rows"]:
            tables.setdefault(t, []).append(row)
        for t, rows in tables.items():
            plain = not any(r["children"] or r["rows"] for r in rows)
            if not full and (n["mark"] == "predefined" or plain and len(rows) > SHORT_ROWS):
                kids.append({"label": "%s: %d entries" % (t, len(rows))})
            else:
                kids += [one(r, t) for r in rows]
        return {"label": label, "children": kids + [one(c) for c in n["children"]]}

    return inspector.render_tree(one(root))


def _codes(appliance, root: dict, small: dict, places: dict) -> tuple[str, str]:
    """``(code, code with every parameter)``: each object of the tree has its block in both.

    *small*: the blocks of the device's configuration file, which has neither the
    predefined objects nor the values nobody changed. Those come from ``show
    full-configuration``. *places*: ``{key: (CLI path or urn, name)}``."""
    from . import backup
    try:
        got = spo_tree.cli_blocks(backup.ssh_config_backup(appliance), list(places.values()),
                                  getattr(appliance, "vdom", None) or "root")
        whole = {k: got[p] for k, p in places.items() if p in got}
    except Exception as exc:  # noqa: BLE001 -- a device without SSH still has its file
        whole, root["no_cli"] = {}, str(exc)[:200] or type(exc).__name__
    marks = {n["key"]: n["mark"] for n in _nodes(root) if n["key"]}
    short, full, missing = [], [], []
    for k in places:
        if k not in small and k not in whole:
            missing.append(k[1])
            continue
        said = "# %s: %s\n" % (k[1].replace('"', "'"), marks[k]) if marks.get(k) else ""
        short.append(said + (small.get(k) or _brief_block(whole[k])))
        full.append(said + (whole.get(k) or small[k]))
    return _code("\n".join(short), missing), _code("\n".join(full), missing)


def _brief_block(block: str) -> str:
    """A block of the full configuration without what is not set, long texts cut."""
    out, lines = [], block.split("\n")
    for line, inside in zip(lines, _continuations(lines)):
        if inside:
            out[-1] += " " + line.strip()
        elif not line.lstrip().startswith("unset "):
            out.append(line)
    for i, line in enumerate(out):
        m = re.match(r'(\s*set \S+ )"(.*)"\s*$', line)
        if m and len(m[2]) > MAX_VALUE:
            out[i] = '%s"%s… (%d characters)"' % (m[1], m[2][:MAX_VALUE].rstrip("\\"), len(m[2]))
    return "\n".join(out)


def _code(text: str, missing: list[str]) -> str:
    """CLI blocks indented the same way for both products, without a secret."""
    lines = text.split("\n")
    out, depth, drop = [], 0, False
    for line, inside in zip(lines, _continuations(lines)):
        if inside:
            if not drop:
                out.append(line)
            continue
        drop = False
        line = line.lstrip()
        if line.rstrip() in ("next", "end"):
            depth -= 1
        m = re.match(r'set (\S+) "?(.*)', line)
        if m and _value(m[1], m[2].rstrip('"')) == HIDDEN:
            line, drop = "set %s %s" % (m[1], HIDDEN), True
        if line.startswith("config "):
            line = " ".join(line.split())
        out.append("    " * depth + line)
        if line.startswith(("config ", "edit ")):
            depth += 1
    if missing:
        out += ["", "# Used too, but the device does not write them in its configuration: "
                + ", ".join(dict.fromkeys(missing))]
    return "\n".join(out)


def read(appliance, name: str) -> dict:
    """``{"tree", "full", "code", "objects", "notes", "at"}`` of one service."""
    root, (code, code_full), notes = (_fortiadc if appliance.kind == "fortiadc" else _fortiweb)(appliance, name)
    lost, no_cli = root.get("unfollowed") or [], root.get("no_cli")
    if lost:
        logger.warning("service tree: %s on %s does not follow %s", name, appliance.name, lost)
    brief = _brief(root, appliance.kind) + "\n\n"
    return {"tree": brief + draw(root, False), "full": brief + draw(root, True), "code": code,
            "code_full": code_full, "objects": len(_order(root)), "complete": not notes,
            "notes": notes + (["The configuration of the device names parts that this tree does not "
                               "follow. Please report it: " + "; ".join(lost[:10])] if lost else [])
            + (["The device did not give its full configuration over SSH, so the code has neither the "
                "predefined parts nor the default values: " + no_cli] if no_cli else []),
            "at": time.strftime("%Y-%m-%d %H:%M:%S")}


# --------------------------------------------------------------------------- #
#  SATOM's copy                                                                #
# --------------------------------------------------------------------------- #
def stored(appliance, name: str) -> dict | None:
    """The last tree read of this service, None when it was never read.
    ``changed``: SATOM wrote on the device since, or its hourly sync found a change."""
    from ..models_service_owners import ServiceTreeCopy
    from . import change_undo
    row = ServiceTreeCopy.query.filter_by(appliance_id=appliance.id, service=name).first()
    if row is None or "code_full" not in row.payload:  # an older copy has half the code: read again
        return None
    return dict(row.payload, changed=bool(change_undo.changes(
        appliance, limit=1, since=row.read_at)))


def refresh(appliance, name: str) -> dict:
    """Read the device and keep the answer. An incomplete read is shown, not kept."""
    from ..extensions import db
    from ..models_service_owners import ServiceTreeCopy
    aid, started = appliance.id, datetime.utcnow()
    got = read(appliance, name)
    if got["complete"]:
        try:
            row = ServiceTreeCopy.query.filter_by(appliance_id=aid, service=name).first()
            if row is None:
                row = ServiceTreeCopy(appliance_id=aid, service=name)
                db.session.add(row)
            row.read_at, row.payload_json = started, json.dumps(got)
            db.session.commit()
        except Exception as exc:  # noqa: BLE001 -- a read-only standby, or two readers at once
            db.session.rollback()
            logger.info("service tree: %s of appliance %s not kept: %s", name, aid, exc)
    return dict(got, changed=False)
