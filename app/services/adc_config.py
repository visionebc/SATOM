"""A FortiADC's whole configuration, read in one request.

``GET /api/downloader/config?entire=enable`` answers a ZIP (measured on 8.0.4,
0.1 s): ``fadc_config.conf`` holds every object with EVERY parameter (defaults
and ``unset`` included), every child row, and each secret in its ``ENC`` form;
``config_file.tar`` holds the files behind the objects (error pages, schemas,
scripts, certificates). REST cannot answer the same question: it hides every
secret (``ENC xxxxx``) and names no file. The ZIP carries secrets, so it lives
in memory only and is never written, logged or returned to a page.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
import zipfile
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

#: A lab box answers 0.5 MB; a ZIP past this is not a configuration.
MAX_BYTES = 256 * 1024 * 1024
FILE_ROOT = "home/backup_config_file/"


class AdcConfigError(RuntimeError):
    """The configuration could not be read or understood."""


@lru_cache(maxsize=1)
def refs() -> dict[str, dict[str, tuple[str, tuple[str, ...]]]]:
    """``table -> CLI field -> (REST field, target tables)``: every field of
    every table a virtual server reaches that names another object."""
    raw = json.loads((Path(__file__).resolve().parent.parent / "registry" / "data"
                      / "adc_refs.json").read_text(encoding="utf-8"))["refs"]
    return {t: {f: (rest, tuple(target.split(";"))) for f, (rest, target) in d.items()}
            for t, d in raw.items()}


def logical(cli_path: str) -> str:
    """``system certificate OCSP_stapling`` -> ``system_certificate_ocsp_stapling``."""
    return re.sub(r"[ .-]+", "_", cli_path.strip()).lower()


_ACRONYMS = {w.lower(): w for w in """ADFS API CA CAA CORS CRL CSRF DLP DNS DoS FW GeoIP HSM HSTS HTML HTTP
HTTP2 HTTP3 ID IdP iframe IP IPS JSON JWT KDF LB LDAP mTLS NAT NTLM OCSP OIDC OpenAPI QoS QUIC RADIUS
RS SAML SDN SMTP SOAP SNI SP SQL SSL SSO TCP TLS URI URL VS WAF WSDL XML XSS ZTNA""".split()}


def title(name: str) -> str:
    """``client-ssl-profile`` as a page prints it: ``Client SSL Profile``."""
    return " ".join(_ACRONYMS.get(w, w.capitalize())
                    for w in name.replace("_", "-").lower().split("-"))


@dataclass
class Node:
    """One ``edit`` block (or one child row)."""
    name: str
    fields: dict[str, list[str]] = field(default_factory=dict)      # set lines, as tokens
    unset: list[str] = field(default_factory=list)
    children: dict[str, dict[str, "Node"]] = field(default_factory=dict)   # CLI table -> id -> row


@dataclass
class Snapshot:
    header: str
    paths: dict[str, str]                       # logical table -> CLI path
    tables: dict[str, dict[str, Node]]          # logical table -> name -> object
    files: dict[str, dict[str, bytes]]          # folder -> file name -> content

    @property
    def version(self) -> str:
        m = re.search(r"-(\d+)\.(\d+)-FW-build(\d+)", self.header)
        return f"{m.group(1)}.{int(m.group(2))} build {m.group(3)}" if m else ""


def tokens(text: str) -> list[str]:
    """The values of one ``set`` line: blank separated, ``"…"`` keeps blanks,
    a backslash escapes the next character inside quotes."""
    out, cur, quoted, seen, i = [], [], False, False, 0
    while i < len(text):
        c = text[i]
        if quoted and c == "\\" and i + 1 < len(text):
            i += 1
            cur.append(text[i])
        elif c == '"':
            quoted, seen = not quoted, True
        elif c.isspace() and not quoted:
            if cur or seen:
                out.append("".join(cur))
            cur, seen = [], False
        else:
            cur.append(c)
        i += 1
    if cur or seen:
        out.append("".join(cur))
    return out


def _open_quote(line: str) -> bool:
    return re.sub(r"\\.", "", line, flags=re.S).count('"') % 2 == 1


def _lines(text: str):
    """Logical lines: a quoted value may hold line breaks."""
    buf = ""
    for line in text.split("\n"):
        buf = f"{buf}\n{line}" if buf else line
        if _open_quote(buf):
            continue
        yield buf
        buf = ""
    if buf:
        raise AdcConfigError("the configuration ends inside a quoted value")


def parse(text: str) -> tuple[str, dict[str, str], dict[str, dict[str, Node]]]:
    """``(header, paths, tables)`` of ``fadc_config.conf``. A singleton
    (``config system global``) is not an object and is left out."""
    paths: dict[str, str] = {}
    tables: dict[str, dict[str, Node]] = {}
    header, stack = "", []          # stack: (rows of this config level, open edit)
    for line in _lines(text):
        s = line.strip()
        if not s:
            continue
        if s.startswith("#"):
            header = header or s
            continue
        word, _, rest = s.partition(" ")
        rest = rest.strip()
        node = stack[-1][1] if stack else None
        if word == "config":
            if not stack:
                key = logical(rest)
                if key == "vdom":
                    raise AdcConfigError(
                        "this FortiADC uses virtual domains; SATOM copies virtual servers "
                        "between boxes with one domain only")
                paths[key] = rest
                rows = tables.setdefault(key, {})
            else:
                rows = node.children.setdefault(rest, {}) if node else {}
            stack.append([rows, None])
        elif word == "edit" and stack:
            name = (tokens(rest) or [""])[0]
            stack[-1][1] = stack[-1][0].setdefault(name, Node(name))
        elif word == "next" and stack:
            stack[-1][1] = None
        elif word == "end" and stack:
            stack.pop()
        elif word in ("set", "unset") and node is not None:
            fname, _, value = rest.partition(" ")
            if word == "set":
                node.fields[fname] = tokens(value)
            else:
                node.unset.append(fname)
    if stack:
        raise AdcConfigError("the configuration is cut short")
    return header, paths, tables


def load(blob: bytes) -> Snapshot:
    """The snapshot inside the ZIP the box answers."""
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            if sum(i.file_size for i in z.infolist()) > MAX_BYTES:
                raise AdcConfigError("the configuration download is too large")
            text = z.read("fadc_config.conf").decode("utf-8", "replace")
            tar = z.read("config_file.tar") if "config_file.tar" in z.namelist() else b""
    except (zipfile.BadZipFile, KeyError) as exc:
        raise AdcConfigError(f"the box did not answer a configuration ZIP: {exc}") from exc
    files: dict[str, dict[str, bytes]] = {}
    if tar:
        with tarfile.open(fileobj=io.BytesIO(tar)) as t:
            for m in t.getmembers():
                parts = m.name.removeprefix(FILE_ROOT).split("/")
                if m.isfile() and len(parts) == 3:        # global|root / folder / file
                    files.setdefault(parts[1], {})[parts[2]] = t.extractfile(m).read()
    header, paths, tables = parse(text)
    return Snapshot(header, paths, tables, files)


def fetch(client) -> Snapshot:
    """Read the box behind a connected FortiADC client."""
    resp = client._api("GET", "/api/downloader/config",
                       params={"entire": "enable", "password": "", "type": "local"})
    if resp.status_code != 200 or resp.content[:2] != b"PK":
        raise AdcConfigError("the box refused the configuration download: "
                             + (client._device_error(resp) or f"HTTP {resp.status_code}")
                             + " (it needs an administrator with full access)")
    return load(resp.content)


def file_digest(data: bytes) -> str:
    """What two copies of a file are compared by. A ZIP is compared by what it
    holds: the archive itself carries dates."""
    if data[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                return hashlib.sha256(repr(sorted((i.filename, i.CRC, i.file_size)
                                                  for i in z.infolist())).encode()).hexdigest()
        except zipfile.BadZipFile:
            pass
    return hashlib.sha256(data).hexdigest()
