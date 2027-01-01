"""Clone or migrate a FortiADC virtual server with everything it is made of.

The source is read from the box's own whole-configuration download
(:mod:`app.services.adc_config`), so every parameter, every child row, every
secret (in its ``ENC`` form, which another FortiADC accepts) and every file is
there. :func:`walk` follows the reference map to the last object, :func:`plan`
compares each one with the destination down to the parameter, the operator
answers for what is missing or different, and :func:`apply` writes the answers
and reads the destination back: the verdict is a parameter-by-parameter
comparison of what the box holds, never the box's "ok".

An object that is live on the destination is NEVER edited: another virtual
server may use it. A different one is kept, or the source's is copied beside it
under a new name (and so is whatever names it, up to the virtual server).

Private keys do not travel: a FortiADC exports them locked with a phrase of its
own. The key comes from SATOM's certificate store, from the key's passphrase or
from a pasted PEM, or the copy uses a certificate the destination has.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from . import adc_config, change_freeze
from .adc_config import Node, Snapshot, logical, refs
from .jobs import JobCancelled
from .ssh_console import FortiWriteSSH

VS = "load_balance_virtual_server"
CERT = "system_certificate_local"
#: Part of the box, not of the service: never copied, the operator picks one.
PLACE = ("system_interface", "system_traffic_group")
#: Without it there is no virtual server to create.
ESSENTIAL = ("load_balance_profile",)
#: Names the box fills in by itself.
DERIVED = {"virtual-server-name", "ADFS-pub-name"}
#: Reference fields a child row can live without; a row that loses any other
#: one names nothing any more and is not created.
_OPTIONAL = re.compile(r"exception|action|health-check|ssl-profile|ocsp|intermediate|crl|"
                       r"interface|headers|tags", re.I)
#: Stored in clear in the configuration (a health check's ``secret-key``), so
#: the name decides, not the ``ENC`` mark.
_SECRET = re.compile(r"passw|passphrase|secret|community|credential|private|(^|-)token$|"
                     r"^(api-)?key$|uuid", re.I)
_PLAIN = {"password-type", "api-key-location", "api-key-verification", "allowed-credentials",
          "credential-stuffing-defense", "password_field", "password-parameter"}


@dataclass(frozen=True)
class FileKind:
    """How the file behind an object is read (folder) and written (upload)."""
    fields: tuple[str, ...]         # CLI fields that name the file
    folder: str
    route: str = ""                 # "" = SATOM cannot upload it
    part: str = ""
    form: tuple[tuple[str, str], ...] = ()      # form field -> CLI field


#: Measured on 8.0.4: folder in the download, upload route and form of each.
FILES: dict[str, FileKind] = {
    "load_balance_error_page": FileKind(("error-page-file",), "error-page", "error_page",
                                        "errorPageFile", (("vpath", "vpath"),)),
    "load_balance_captcha_profile": FileKind(
        ("captcha-page-package",), "captcha-profile", "captcha_cust", "custFormPageFile",
        (("custom_page", "custom-captcha-page"), ("vpath", "vpath"),
         ("pic_difficulty", "picture-difficulty"), ("max_retry_times", "max-attempts"),
         ("max_picture_changes", "max-picture-changes"),
         ("max_block_period", "max-block-period"),
         ("max_verify_period", "max-verify-period"),
         ("max_valid_period", "max-valid-period"))),
    "user_cust_auth_form": FileKind(
        ("auth_form-file",), "cust_auth_form", "cust_form", "custFormPageFile",
        (("Username field name", "username_field"), ("Password field name", "password_field"),
         ("Virtual Path", "virtual_path"))),
    "security_waf_json_schema_file": FileKind(("json-schema-file",), "json-schema-file",
                                              "json_schema", "errorPageFile"),
    "security_waf_xml_schema_file": FileKind(("xml-schema-file",), "xml-schema-file",
                                             "xml_schema", "errorPageFile"),
    "security_waf_soap_wsdl_file": FileKind(("wsdl-file",), "soap-wsdl-file",
                                            "wsdl_validation", "errorPageFile"),
    "security_waf_openapi_schema_file": FileKind(("openapi-schema-file",), "openapi-schema-file",
                                                 "openapi_schema", "File"),
    "system_health_check_script": FileKind(("script-file",), "health-check-script",
                                           "hc_script", "scriptFile"),
    "user_saml_idp": FileKind(("idp-file",), "saml-idp", "user_saml_idp", "idpfile"),
    "system_certificate_ca": FileKind(("certificate-file",), "ca", "certificate_ca", "local_pc"),
    "system_certificate_intermediate_ca": FileKind(("certificate-file",), "intermediate_ca",
                                                   "certificate_intmed_ca", "cert"),
    "system_certificate_remote": FileKind(("certificates-file",), "remote",
                                          "certificate_remote", "local_pc"),
    "system_certificate_crl": FileKind(("crl-file",), "crl", "certificate_crl", "local_pc"),
    CERT: FileKind(("certificate-file", "private-key-file", "csr-file"), "local",
                   "certificate_local", "cert"),
    "system_scripting": FileKind(("scripting-file",), "scripting", "script"),
    "system_stream_scripting": FileKind(("scripting-file",), "stream_scripting", "script"),
    # A response made elsewhere; with an ``OCSP`` the box downloads its own.
    "system_certificate_ocsp_stapling": FileKind(("OCSP-response-file",), "OCSP_stapling"),
    "user_app_theme": FileKind(("logo-file", "favicon-file"), "app-theme", "app_theme_icon",
                               "thumbnail_file"),
}
THEME = "user_app_theme"
BOOKMARK = "user_app_bookmark"
MAX_NAME = 63


class CloneError(RuntimeError):
    """The copy cannot be planned or was not made; the text is for the operator."""


class Unanswered(CloneError):
    """An object needs an answer it did not get (or the box changed since)."""

    def __init__(self, keys: list[str]):
        super().__init__("answer for these objects first: " + ", ".join(
            k.partition("|")[2] or k for k in keys))
        self.keys = keys


# --------------------------------------------------------------------------- #
#  What the virtual server is made of                                           #
# --------------------------------------------------------------------------- #
@dataclass
class Item:
    table: str
    name: str
    node: Node
    users: list[str] = field(default_factory=list)       # keys of what names it
    children: list[str] = field(default_factory=list)    # keys of what it names
    state: str = ""
    diffs: list[dict] = field(default_factory=list)
    blind: list[str] = field(default_factory=list)       # what cannot be compared
    choices: list[str] = field(default_factory=list)
    default: str = ""
    others: list[str] = field(default_factory=list)      # names "use" may pick
    detail: str = ""

    @property
    def key(self) -> str:
        return f"{self.table}|{self.name}"


def _target(snap: Snapshot, targets: Iterable[str], value: str) -> str:
    """The table of ``targets`` that holds ``value`` ("" = built into the
    firmware: ``Google`` as a search engine, ``CH`` as a region, ``NONE``)."""
    return next((t for t in targets if value in snap.tables.get(t, {})), "")


def _named(snap: Snapshot, table: str, node: Node) -> list[tuple[str, str]]:
    """``(table, name)`` of every object this one names, child rows included."""
    out = []
    for f, (_rest, targets) in refs().get(table, {}).items():
        for v in node.fields.get(f, ()):
            t = _target(snap, targets, v)
            if t:
                out.append((t, v))
    for ctable, rows in node.children.items():
        for row in rows.values():
            out += _named(snap, f"{table}_child_{logical(ctable)}", row)
    return list(dict.fromkeys(out))


def walk(snap: Snapshot, names: Iterable[str]) -> list[Item]:
    """Every object these virtual servers reach, what is named first; each
    virtual server (state ``root``) comes after everything it is made of."""
    seen: dict[tuple[str, str], Item] = {}
    done: list[Item] = []

    def visit(table: str, name: str) -> Item:
        it = seen[(table, name)] = Item(table, name, snap.tables[table][name])
        if table not in PLACE:
            for t, n in _named(snap, table, it.node):
                child = seen.get((t, n)) or visit(t, n)
                it.children.append(child.key)
                child.users.append(it.key)
        done.append(it)
        return it

    for vs in dict.fromkeys(names):
        if vs not in snap.tables.get(VS, {}):
            raise CloneError(f"the source has no virtual server named {vs}")
        visit(VS, vs).state = "root"
    if not done:
        raise CloneError("choose a virtual server")
    return done


# --------------------------------------------------------------------------- #
#  Comparison                                                                   #
# --------------------------------------------------------------------------- #
def _is_secret(name: str) -> bool:
    return name not in _PLAIN and bool(_SECRET.search(name))


def shown(name: str, values: list[str] | None) -> str:
    """A value as a page or a report may print it."""
    if values is None:
        return "—"
    if values[:1] == ["ENC"] or _is_secret(name):
        return "(hidden)"
    return " ".join(v if v else '""' for v in values)


def _node_diffs(table: str, a: Node, b: Node, where: str = "") -> tuple[list[dict], list[str]]:
    skip = DERIVED | set(FILES[table].fields if table in FILES else ())
    if table == CERT:
        skip = skip | {"password"}          # the phrase the box made for its own key file
    diffs, blind = [], []
    for f in dict.fromkeys([*a.fields, *b.fields]):
        if f in skip:
            continue
        x, y = a.fields.get(f), b.fields.get(f)
        if x == y:
            continue
        if x and y and x[0] == y[0] == "ENC":
            blind.append(where + f)         # each box encrypts in its own way
            continue
        diffs.append({"where": where, "field": f, "src": shown(f, x), "dst": shown(f, y)})
    for ctable in dict.fromkeys([*a.children, *b.children]):
        ra, rb = a.children.get(ctable, {}), b.children.get(ctable, {})
        sub = f"{table}_child_{logical(ctable)}"
        for rid in dict.fromkeys([*ra, *rb]):
            at = f"{where}{ctable} {rid} › "
            if rid not in ra or rid not in rb:
                row, side = (ra.get(rid) or rb[rid]), ("src" if rid in ra else "dst")
                text = ", ".join(f"{f}={shown(f, v)}" for f, v in list(row.fields.items())[:4])
                diffs.append({"where": f"{where}{ctable} {rid}", "field": "",
                              "src": "—", "dst": "—", side: text or "(empty row)"})
                continue
            d, bl = _node_diffs(sub, ra[rid], rb[rid], at)
            diffs += d
            blind += bl
    return diffs, blind


def files_of(snap: Snapshot, table: str, node: Node) -> list[tuple[str, bytes | None]]:
    """``(file name, content)`` behind an object; content None = the box names
    a file it does not hand out (its factory ones)."""
    kind = FILES.get(table)
    if kind is None or (table.endswith("_ocsp_stapling") and node.fields.get("OCSP")):
        return []
    names = [v[0] for f in (kind.fields if table == THEME else kind.fields[:1])
             if (v := node.fields.get(f)) and v[0]]
    return [(n, snap.files.get(kind.folder, {}).get(n)) for n in names]


def _digest(table: str, data: bytes) -> str:
    if table.startswith("system_certificate_"):
        data = b"".join(data.split())       # line ends differ between uploads
    return adc_config.file_digest(data)


def compare(table: str, a: Node, b: Node, sa: Snapshot, sb: Snapshot) -> tuple[list, list]:
    """``(differences, what could not be compared)`` of one object on two boxes."""
    diffs, blind = _node_diffs(table, a, b)
    mine, theirs = files_of(sa, table, a), files_of(sb, table, b)
    for k in range(max(len(mine), len(theirs))):
        na, fa = mine[k] if k < len(mine) else ("", None)
        nb, fb = theirs[k] if k < len(theirs) else ("", None)
        if fa is None and fb is None:
            if na and sa is not sb:
                blind.append(f"file {na}")
        elif fa is None or fb is None or _digest(table, fa) != _digest(table, fb):
            diffs.append({"where": "", "field": "file",
                          "src": f"{na} ({len(fa)} bytes)" if fa else na or "—",
                          "dst": f"{nb} ({len(fb)} bytes)" if fb else nb or "—"})
    return diffs, blind


# --------------------------------------------------------------------------- #
#  The plan: one question per object that is missing or different               #
# --------------------------------------------------------------------------- #
def plan(src: Snapshot, dst: Snapshot, names: Iterable[str],
         key_known: Callable[[bytes], bool] = lambda pem: False) -> list[Item]:
    """The items of :func:`walk` with what the destination has of each one.

    ``same`` nothing to do · ``unsure`` the same except a secret, which each
    box encrypts in its own way: keep it or copy the source's · ``missing`` copy or leave out · ``different`` keep
    the destination's or copy the source's under a new name · ``material`` a
    certificate whose private key SATOM must be given · ``place`` an interface
    or traffic group to pick · ``unsupported`` cannot be copied."""
    items = walk(src, names)
    for it in items:
        if it.state == "root":
            continue
        have = dst.tables.get(it.table, {})
        files = files_of(src, it.table, it.node)
        kind = FILES.get(it.table)
        leave = [] if it.table in ESSENTIAL else ["skip"]
        if it.table in PLACE:
            it.state, it.others, it.choices = "place", list(have), ["use"]
            it.default = f"use:{it.name}" if it.name in have else ""
            continue
        if it.name in have:
            it.diffs, it.blind = compare(it.table, it.node, have[it.name], src, dst)
            it.state = "different" if it.diffs else "unsure" if it.blind else "same"
            if it.state == "same":
                continue
        no_way = (it.table not in dst.paths and "this FortiADC version does not have it"
                  or files and not kind.route and "its file is uploaded by hand"
                  or any(d is None for _n, d in files)
                  and "the source does not hand out its file" or "")
        if it.table == CERT:
            it.others = [n for n in have if n != it.name]
            it.detail = "" if no_way else ("key in SATOM" if key_known(files[0][1])
                                           else "key needed")
        if it.state == "unsure" and no_way:     # a factory certificate, say
            it.state = "same"
            continue
        if it.state in ("different", "unsure"):
            it.choices = ["keep"] + ([] if no_way else ["rename"])
            it.default = "keep" if it.state == "unsure" else ""
        elif no_way:
            it.state, it.detail, it.choices = "unsupported", no_way, leave
        elif it.table == CERT:
            it.state, it.choices = "material", ["copy", *leave]
        else:
            it.state, it.default, it.choices = "missing", "copy", ["copy", *leave]
        if it.others:
            it.choices.append("use")
    return items


def as_rows(items: list[Item]) -> list[dict]:
    """The plan for a page: no value a page must not show."""
    return [{"key": it.key, "table": it.table, "label": label(it.table), "name": it.name,
             "state": it.state, "diffs": it.diffs[:200], "n_diffs": len(it.diffs),
             "blind": it.blind[:50], "choices": it.choices, "default": it.default,
             "others": it.others, "detail": it.detail, "children": it.children,
             "users": [u.partition("|")[2] for u in it.users]}
            for it in items]


def label(table: str) -> str:
    if table in ("load_balance_profile", "security_waf_profile"):       # both are "Profile"
        return adc_config.title(table.removeprefix("security_"))
    name = re.sub(r"^(load_balance|security_waf|security|system|user)_", "", table)
    return adc_config.title(re.sub(r"^([a-z]+)_\1_", r"\1_", name))


@dataclass
class Resolved:
    names: dict[str, str | None]        # item key -> name on the destination (None = left out)
    create: list[tuple[Item, str]]      # what is named first, before what names it
    why: dict[str, str]                 # item key -> why it is copied under another name


def _free(name: str, taken: set[str]) -> str:
    n = 2
    while (new := f"{name[:MAX_NAME - len(str(n)) - 1]}-{n}") in taken:
        n += 1
    return new


def resolve(items: list[Item], choices: dict[str, str], dst: Snapshot,
            new_names: dict[str, str] | None = None) -> Resolved:
    """Turn the answers into what is created and under which name
    (``new_names``: virtual server -> its name on the destination)."""
    by_key = {it.key: it for it in items}
    roots = {it.key: (new_names or {}).get(it.name) or it.name
             for it in items if it.state == "root"}
    for name in roots.values():
        if name in dst.tables.get(VS, {}):
            raise CloneError(f"the destination already has a virtual server named {name}")
    if len(set(roots.values())) < len(roots):
        raise CloneError("two virtual servers would get the same name")
    reach, picked, missing = set(roots), {}, []
    for it in reversed(items):              # what names an object comes before it
        if it.key not in reach:
            continue
        if it.state in ("root", "same"):
            reach.update(it.children)
            continue
        pick = str(choices.get(it.key) or "")
        verb, _, arg = pick.partition(":")
        if verb not in it.choices or (verb == "use" and arg not in it.others):
            missing.append(it.key)
            continue
        picked[it.key] = pick
        if verb in ("copy", "rename") or (verb == "keep" and it.state == "unsure"):
            reach.update(it.children)
    if missing:
        raise Unanswered(missing)
    out = Resolved({}, [], {})
    taken = {t: set(rows) for t, rows in dst.tables.items()}
    for it in items:                        # a new name never lands on another item's
        taken.setdefault(it.table, set()).add(it.name)
    for it in items:
        if it.key not in reach:
            continue
        verb, _, arg = picked.get(it.key, "").partition(":")
        moved = [c for c in it.children if out.names.get(c, by_key[c].name) != by_key[c].name]
        name: str | None = it.name
        create = False
        if it.key in roots:
            name, create = roots[it.key], True
        elif verb == "skip":
            name = None
        elif verb == "use":
            name = arg
        elif verb == "copy":
            create = True
        elif verb == "rename" or (it.state in ("same", "unsure") and moved):
            create, name = True, _free(it.name, taken[it.table])
            out.why[it.key] = ("the destination keeps its own" if verb == "rename" else
                               "it names " + ", ".join(c.partition("|")[2] for c in moved))
        if create:
            taken[it.table].add(name)
            out.create.append((it, name))
        out.names[it.key] = name
    return out


def carry(src: Snapshot, table: str, node: Node, names: dict[str, str | None],
          left: list[str], at: str = "") -> Node:
    """The object as the destination must hold it: the names it uses there, and
    without what was left out (each one said in ``left``)."""
    out = Node(node.name, {}, list(node.unset), {})
    rr = refs().get(table, {})
    for f, values in node.fields.items():
        if f in DERIVED:
            continue
        if f in rr:
            kept = []
            for v in values:
                t = _target(src, rr[f][1], v)
                to = names.get(f"{t}|{v}", v) if t else v
                if to is None:
                    left.append(f"{at}{f}: {v}")
                else:
                    kept.append(to)
            if values and not kept:
                continue
            values = kept
        out.fields[f] = values
    if table == BOOKMARK and node.fields.get("icon-customize") == ["customized"]:
        out.fields["icon-customize"] = ["default"]      # the box does not hand it out
        left.append(f"icon: {' '.join(out.fields.pop('icon-file', []))} (upload it by hand)")
    for ctable, rows in node.children.items():
        sub = f"{table}_child_{logical(ctable)}"
        keep = out.children.setdefault(ctable, {})
        for rid, row in rows.items():
            new = carry(src, sub, row, names, left, f"{at}{ctable} {rid} › ")
            gone = [f for f in refs().get(sub, {})
                    if row.fields.get(f) and f not in new.fields and not _OPTIONAL.search(f)]
            if not gone:
                keep[rid] = new
    return out


# --------------------------------------------------------------------------- #
#  Writing                                                                      #
# --------------------------------------------------------------------------- #
_BARE = re.compile(r"[\w./:,@+=%*-]+\Z")


def _word(value: str) -> str:
    if _BARE.match(value):
        return value
    if re.search(r"[\x00-\x1f\x7f]", value):
        raise CloneError("a value holds a control character or a line break, which the "
                         "FortiADC command line cannot take")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def block(path: str, node: Node, name: str, skip: Iterable[str] = ()) -> list[str]:
    """The CLI lines that create ``node`` as ``name``."""
    def body(n: Node, leave: Iterable[str]) -> list[str]:
        out = [f"set {f} " + " ".join(map(_word, v))
               for f, v in n.fields.items() if f not in leave and v]
        for ctable, rows in n.children.items():
            if rows:
                out.append(f"config {ctable}")
                for rid, row in rows.items():
                    out += [f"edit {_word(rid)}", *body(row, DERIVED), "next"]
                out.append("end")
        return out
    return [f"config {path}", f"edit {_word(name)}", *body(node, {*DERIVED, *skip}),
            "next", "end"]


class AdcCli(FortiWriteSSH):
    """The write session: one line, wait for the prompt, next line. The lines
    are built here from a parsed configuration, never typed by a person."""

    _PROMPT = re.compile(r"\S+ (\([^)\r\n]*\) )?# ?\Z")
    _CTL = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|[\x07\x08\x0f\x0e]")
    _BAD = re.compile(r"fail|error|invalid|unknown|not found|incomplete|denied|must be", re.I)

    def line(self, text: str, maxt: float = 30.0) -> str:
        """Send one line; the device's complaint about it, or ""."""
        change_freeze.check_cli(self, text)
        # A '?' asks for help on this CLI, also inside quotes: Ctrl-V before it.
        self._shell.sendall((text.replace("?", "\x16?") + "\n").encode())
        buf, start = "", time.monotonic()
        while time.monotonic() - start < maxt:
            if not self._shell.recv_ready():
                if self._shell.closed:
                    break
                time.sleep(0.003)
                continue
            buf += self._shell.recv(1 << 20).decode("utf-8", "replace")
            clean = self._CTL.sub("", buf)
            if self._PROMPT.search(clean[-200:]):
                # What follows the echo of the line; the last line is the prompt.
                said = [x.strip() for x in clean.replace("\r", "\n").split("\n")[1:-1]]
                said = [x for x in said if x and x not in text and self._BAD.search(x)]
                return " ".join(said)[:300]
        raise CloneError("the FortiADC command line stopped answering")

    def send(self, lines: list[str]) -> list[dict]:
        """Every refused line, with its values hidden when they are secret."""
        bad = []
        for text in lines:
            said = self.line(text)
            if said:
                word, _, rest = text.partition(" ")
                f, _, v = rest.partition(" ")
                if shown(f, v.split()) == "(hidden)":       # it may quote the value
                    said = re.sub(r"'[^']*'", "'…'", said)
                bad.append({"line": f"{word} {f} {shown(f, v.split())}".strip()
                            if word == "set" else text, "said": said})
        return bad

    def delete(self, path: str, name: str) -> None:
        self.send([f"config {path}", f"delete {_word(name)}", "end"])


def key_matches(cert_pem: bytes, key_pem: bytes, password: str = "") -> str:
    """The private key of ``cert_pem`` as an unlocked PEM; CloneError when it
    does not open or belongs to another certificate."""
    from .cert_manager import CertManagerError, _key_pem, _load_external
    try:
        _leaf, key, _n = _load_external(cert_pem, key_pem.decode("utf-8", "replace"), password)
    except CertManagerError as exc:
        raise CloneError(str(exc)) from exc
    return _key_pem(key)


def stored_key(cert_pem: bytes) -> str:
    """The key of this certificate in SATOM's own store, or ""."""
    from ..models import ManagedCertificate
    from .cert_manager import _certs_from_pem, _spki
    certs = _certs_from_pem(cert_pem.decode("utf-8", "replace"))
    if not certs:
        return ""
    want = _spki(certs[0].public_key())
    for row in ManagedCertificate.query.all():
        mine = _certs_from_pem(row.cert_pem or "")
        if any(_spki(c.public_key()) == want for c in mine) and row.private_key:
            return row.private_key
    return ""


def collect_keys(src: Snapshot, create: list[tuple[Item, str]],
                 given: dict[str, dict]) -> dict[str, str]:
    """``item key -> unlocked private key`` of every certificate to be created.
    Checked against the certificate HERE, before the first write."""
    out = {}
    for it, _name in create:
        if it.table != CERT:
            continue
        cert = files_of(src, CERT, it.node)[0][1]
        entry = given.get(it.key) or {}
        try:
            if entry.get("pem"):
                out[it.key] = key_matches(cert, entry["pem"].encode(), entry.get("passphrase", ""))
            elif entry.get("passphrase"):
                locked = src.files.get("local", {}).get(
                    (it.node.fields.get("private-key-file") or [""])[0])
                if not locked:
                    raise CloneError("the source does not hand out its key file")
                out[it.key] = key_matches(cert, locked, entry["passphrase"])
            else:
                out[it.key] = stored_key(cert)
        except CloneError as exc:
            raise CloneError(f"certificate {it.name}: {exc}") from exc
        if not out[it.key]:
            raise CloneError(f"certificate {it.name}: SATOM does not have its private key; "
                             "give the passphrase or the key, or use another certificate")
    return out


def _upload(client, table: str, node: Node, name: str, fname: str, data: bytes,
            key: str = "") -> None:
    from ..clients.fortiadc import FortiADCError
    kind = FILES[table]
    if table == CERT:
        client.upload_local_certificate(name, data.decode("utf-8", "replace"), key)
        return
    if kind.part == "script" or kind.route == "script":
        client.create(table, {"mkey": name, "script": data.decode("utf-8")})
        return
    ext = "." + fname.rsplit(".", 1)[1] if "." in fname else ".xml"
    up = f"{name}{ext}"
    if table == THEME:
        up = fname
    form = {"mkey": up if kind.route == "hc_script" else name, "vdom": "root", "update": "false",
            "file": "", **{k: (node.fields.get(f) or [""])[0] for k, f in kind.form}}
    if table == THEME:
        form = {"type": fname.partition("_")[0], "theme": name}
    if table == "system_certificate_crl":
        form["crldp_status"] = "disable"
    if kind.part != "local_pc":
        form["local_pc"] = "C:\\fakepath\\" + up
    if not client._token:
        client.login()
    resp = client._request("POST", f"/api/upload/{kind.route}", params={"vdom": "root"},
                           headers={"Authorization": f"Bearer {client._token}"},
                           cookies=client._cookies, data=form, files={kind.part: (up, data)})
    err = client._device_error(resp)
    if err:
        raise FortiADCError(err)


def _explain(client, text: str) -> str:
    """The device's own words for its error number (``-61`` says nothing)."""
    m = re.search(r"errcode (-\d+)", text)
    if not m:
        return text
    try:
        table = client._payload(client._api("GET", "/api/platform/errMsg"))
        said = table.get(m.group(1)) if isinstance(table, dict) else ""
    except Exception:  # noqa: BLE001 — only the wording is lost
        said = ""
    return f"{text}: {said}" if said else text


def apply(src: Snapshot, dst: Snapshot, todo: Resolved, *, client: Any, cli: AdcCli,
          keys: dict[str, str], address: dict[str, str] | None = None,
          step: Callable[[int, int, str], None] = lambda i, n, text: None) -> dict:
    """Create everything on the destination, read it back and compare. A copy
    that did not end up there is undone, all of it; a virtual server is created
    disabled. ``address``: virtual server -> another IP address."""
    made: list[tuple[str, str]] = []
    rows, want = [], {}
    error, stopped, now = "", False, dst
    try:
        for i, (it, name) in enumerate(todo.create):
            step(i, len(todo.create), f"{label(it.table)} {name}")
            left: list[str] = []
            node = carry(src, it.table, it.node, todo.names, left)
            if it.table == VS:
                node.fields["status"] = ["disable"]
                if (address or {}).get(it.name):
                    f = "ip6" if node.fields.get("addr-type") == ["ipv6"] else "ip"
                    node.fields[f] = [address[it.name]]
            row = {"key": it.key, "table": it.table, "label": label(it.table),
                   "source": it.name, "name": name,
                   "why": todo.why.get(it.key, ""), "left_out": left, "refused": [],
                   "diffs": [], "blind": []}
            rows.append(row)
            want[it.key] = node
            files = files_of(src, it.table, it.node)
            skip = FILES[it.table].fields if it.table in FILES else ()
            made.append((it.table, name))
            if it.table != THEME:
                for fname, data in files:
                    _upload(client, it.table, node, name, fname, data, keys.get(it.key, ""))
            if it.table == CERT or (files and not node.children and not set(node.fields) - set(skip)):
                continue                # the upload is the whole object (a JSON schema cannot
                                        # even be opened again: its own ``next`` answers -61)
            late = {}
            if it.table == THEME and files:         # its icons need the theme first
                for f in ("logo", "favicon"):
                    late[f"{f}-customize"] = node.fields.get(f"{f}-customize", ["default"])
                    if node.fields.get(f"{f}-file"):
                        late[f"{f}-file"] = [f"{f}_{name}." + node.fields[f"{f}-file"][0]
                                             .rsplit(".", 1)[-1]]
            path = src.paths[it.table]
            row["refused"] = cli.send(block(path, node, name, {*skip, *late}))
            if late:
                for fname, data in files:
                    f = fname.partition("_")[0]
                    _upload(client, THEME, node, name, late[f"{f}-file"][0], data)
                row["refused"] += cli.send(block(path, Node(name, late), name))
            fatal = [b["said"] for b in row["refused"] if b["line"] in ("next", "end")]
            if fatal:
                raise CloneError(f"{label(it.table)} {name}: {fatal[0]}")
        now = adc_config.fetch(client)
        for (it, name), row in zip(todo.create, rows):
            got = now.tables.get(it.table, {}).get(name)
            if got is None:
                raise CloneError(f"{label(it.table)} {name}: the FortiADC accepted it and "
                                 "does not hold it")
            row["diffs"], row["blind"] = compare(it.table, want[it.key], got, src, now)
    except JobCancelled:
        stopped, error = True, "Stopped by the operator."
    except Exception as exc:  # noqa: BLE001 — whatever stopped it, undo what was made
        error = _explain(client, str(exc) or type(exc).__name__)
        if rows and rows[-1]["name"] not in error:
            error = f"{rows[-1]['label']} {rows[-1]['name']}: {error}"
    undone, stuck = [], []
    if error and made:
        try:
            now = adc_config.fetch(client)
            undone = [(t, n) for t, n in reversed(made)
                      if n in now.tables.get(t, {}) and n not in dst.tables.get(t, {})]
            if undone:
                cli.close()             # the old session may sit inside an open edit
                cli.connect()
                for table, name in undone:
                    cli.delete(src.paths[table], name)
                now = adc_config.fetch(client)
            stuck = [f"{label(t)} {n}" for t, n in undone if n in now.tables.get(t, {})]
        except Exception as exc:  # noqa: BLE001 — say what may be left behind
            stuck = [f"{label(t)} {n}" for t, n in undone or made]
            error += f" The undo did not finish either: {str(exc) or type(exc).__name__}"
    return {"ok": not error, "error": error, "stopped": stopped, "rows": rows,
            "undone": max(0, len(undone) - len(stuck)), "stuck": stuck,
            "different": sum(bool(r["diffs"]) for r in rows),
            "left_out": sum(len(r["left_out"]) for r in rows)}


# --------------------------------------------------------------------------- #
#  The job                                                                      #
# --------------------------------------------------------------------------- #
def read_pair(source, dest) -> tuple[Snapshot, Snapshot]:
    """Both configurations, read now (the same box: read once)."""
    from ..clients.fortiadc import FortiADCClient
    src = adc_config.fetch(FortiADCClient(source))
    return src, src if source.id == dest.id else adc_config.fetch(FortiADCClient(dest))


def _switch(appliance, name: str, status: str) -> str:
    """Enable or disable one virtual server; "" or why it did not happen."""
    from ..clients.fortiadc import FortiADCClient
    from . import device_verify
    client, body = FortiADCClient(appliance), {"status": status}
    try:
        client.update(VS, name, body)
        v = device_verify.adc_after_write(appliance, client, "update", logical=VS,
                                          mkey=name, sent=body)
    except Exception as exc:  # noqa: BLE001 — said in the report
        return str(exc) or type(exc).__name__
    return device_verify.label(v) if device_verify.failed(v) else ""


def finish(report: dict, source, dest, *, migrate: bool, enable: bool) -> None:
    """Turn on what was asked, only behind a complete copy. A migration
    disables the source first (one address must not answer twice) and gives it
    back when the copy cannot be enabled."""
    report["notes"], report["moved"] = [], []
    if not report["ok"]:
        return
    if report["different"] or report["left_out"]:
        if migrate or enable:
            report["notes"].append(
                "The copy is not complete, so it stays disabled and the source keeps "
                "working. Review the report.")
        return
    for row in [r for r in report["rows"] if r["table"] == VS]:
        old, new, why = row["source"], row["name"], ""
        if migrate:
            why = _switch(source, old, "disable")
            if why:
                report["notes"].append(f"{old} was not disabled on {source.name}: {why}")
                report["ok"] = False
                continue
        if enable:
            why = _switch(dest, new, "enable")
            if why:
                report["ok"] = False
                report["notes"].append(f"{new} was not enabled on {dest.name}: {why}")
                if migrate and row["was_enabled"]:
                    back = _switch(source, old, "enable")
                    report["notes"].append(
                        f"{old} is enabled again on {source.name}." if not back else
                        f"{old} could NOT be enabled again on {source.name}: {back}")
                continue
        if migrate:
            report["moved"].append(old)


def copy_now(source, dest, names: list[str], choices: dict[str, str], *,
             given: dict[str, dict] | None = None, new_names: dict[str, str] | None = None,
             address: dict[str, str] | None = None, migrate: bool = False,
             enable: bool = False,
             step: Callable[[int, int, str], None] = lambda i, n, text: None) -> dict:
    """Read both boxes, plan again with the answers, write, read back and turn
    on what was asked. Never raises for a copy that cannot be made: the report
    says why."""
    from ..clients.fortiadc import FortiADCClient
    from . import jobs
    try:
        src, dst = read_pair(source, dest)
        todo = resolve(plan(src, dst, names), choices, dst, new_names)
        keys = collect_keys(src, todo.create, given or {})
        with AdcCli(dest) as cli:
            jobs.note_write(dest.id)
            rep = apply(src, dst, todo, client=FortiADCClient(dest), cli=cli,
                        keys=keys, address=address, step=step)
        for row in rep["rows"]:
            if row["table"] == VS:
                row["was_enabled"] = (src.tables[VS][row["source"]].fields.get("status")
                                      != ["disable"])
        finish(rep, source, dest, migrate=migrate, enable=enable)
        return rep
    except (CloneError, adc_config.AdcConfigError) as exc:
        return {"ok": False, "error": str(exc), "rows": [], "undone": 0, "stuck": [],
                "different": 0, "left_out": 0, "notes": [], "moved": []}


def start_job(flask_app, *, source, dest, names: list[str], choices: dict[str, str],
              given: dict[str, dict], new_names: dict[str, str], address: dict[str, str],
              migrate: bool, enable: bool, by: str, user_id: int | None) -> dict:
    """Copy for real, in the background. ``given`` (passphrases, keys) stays in
    this closure: never in the job, the log or the report."""
    from . import jobs
    src_id, dst_id, sname, dname = source.id, dest.id, source.name, dest.name
    what = "Migrate" if migrate else "Clone"
    title = f"{what} {', '.join(names)}: {sname} → {dname}"
    job = jobs.create_job("adc_clone", title[:200], by=by, cancelable=True, meta={
        "action": what.lower(), "source_id": src_id, "source": sname,
        "dest_id": dst_id, "dest": dname, "policies": names, "enable": enable})

    def _worker(app, job_id):
        with app.app_context():
            from ..extensions import db
            from ..models import Appliance
            from . import notifications as notify
            from .audit import log_action
            src_a, dst_a = (db.session.get(Appliance, i) for i in (src_id, dst_id))
            url = f"/web/adc/clone/report/{job_id}"

            def step(i, n, text):
                jobs.checkpoint(job_id)
                jobs.set_progress(job_id, 5 + int(85 * i / max(1, n)), f"{text} ({i + 1}/{n})")

            rep = copy_now(src_a, dst_a, names, choices, given=given, new_names=new_names,
                           address=address, migrate=migrate, enable=enable, step=step)
            rep.update(source=sname, dest=dname, action=what.lower(), report_url=url)
            log_action(f"adc.{what.lower()}", target=f"{sname} -> {dname}", appliance_id=dst_id,
                       detail=f"by={by} vs={', '.join(names)} ok={rep['ok']} "
                              f"objects={len(rep['rows'])} {rep['error']}"[:900])
            clean = rep["ok"] and not rep["different"]
            text = (rep["error"] or
                    f"{len(rep['rows'])} objects on {dname}, "
                    + (f"{rep['different']} with a difference" if rep["different"]
                       else "every parameter verified"))
            if user_id:
                notify.push(user_id, title[:120], body=text[:300],
                            kind=(notify.Notification.KIND_SUCCESS if clean
                                  else notify.Notification.KIND_ERROR))
            if rep.get("stopped"):
                jobs.finish_cancelled(job_id, message=text, result=rep)
            elif clean:
                jobs.finish_success(job_id, result=rep, message=text)
            else:
                jobs.update_job(job_id, result=rep)
                jobs.finish_error(job_id, " ".join([text, *rep["notes"]])[:500])

    jobs.run_async(flask_app, job["id"], _worker, check={"ids": [dst_id] + [src_id] * migrate})
    return job
