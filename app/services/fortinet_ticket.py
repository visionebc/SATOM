"""A ZIP with what Fortinet support asks for first, and the text of the ticket.

One device: what it is (version, serial number), the diagnostic battery of its
ADOM over read-only SSH, the log lines SATOM can reach, and what changed lately.
Every file goes through the same mask before it is written: passwords, keys and
tokens always; addresses, names and users when the person asks for it -- with the
same label everywhere, so the files still fit together. The serial number stays:
support cannot open the case without it.

SATOM sends nothing. The ZIP stays in the diagnostics folder of this node (the run
that made it is the only one that can download it) and goes after :data:`KEEP_DAYS`.
"""
from __future__ import annotations

import io
import json
import re
import time
import zipfile
from datetime import datetime, timedelta

from . import logcollect, privacy, secret_mask

KEEP_DAYS = 14
#: What a person may hide besides the secrets (services.privacy categories).
HIDE_WORDS = {"addresses": "ips", "host names": "hosts", "user names": "users",
              "e-mail addresses": "emails"}
HIDE = tuple(HIDE_WORDS.values())
_ENC = re.compile(r"\bENC\s+(?!\*)[A-Za-z0-9+/=_-]{6,}")
LOG_ROWS = 200


def file_name(run_id: int) -> str:
    return "ticket_%d_%s.zip" % (run_id, datetime.utcnow().strftime("%Y%m%d%H%M%S"))


def read_file(name: str, run_id: int) -> bytes | None:
    """The ZIP *name* if run *run_id* made it and this node still has it."""
    if not re.fullmatch(r"ticket_%d_\d{14}\.zip" % int(run_id), str(name or "")):
        return None
    p = logcollect._diag_dir() / name
    return p.read_bytes() if p.is_file() else None


def prune() -> None:
    old = time.time() - KEEP_DAYS * 86400
    for p in logcollect._diag_dir().glob("ticket_*.zip"):
        if p.stat().st_mtime < old:
            p.unlink(missing_ok=True)


class Masker:
    """Secrets always, plus the categories asked for."""

    def __init__(self, hide=(), secrets=()):
        self.p = privacy.for_export([h for h in hide if h in HIDE])
        self.secrets = sorted({s for s in secrets if s and len(s) >= 4}, key=len, reverse=True)

    def text(self, s) -> str:
        s = str(s or "")
        for x in self.secrets:          # the login SATOM uses, wherever it was echoed
            s = s.replace(x, "***")
        return self.p.text(_ENC.sub("ENC ***", s))

    def data(self, obj) -> str:
        return self.text(json.dumps(secret_mask.mask(obj), indent=2, default=str,
                                    ensure_ascii=False))


def identity(appliance, client) -> tuple[dict, dict, str]:
    """``({product, model, version, serial, hostname}, raw answer, error)``: the
    device's own words now, SATOM's record where it says nothing."""
    raw, err = {}, ""
    try:
        got = client.status_check()
        raw = got.get("results", got) if isinstance(got, dict) else {}
        raw = raw if isinstance(raw, dict) else {}
    except Exception as exc:  # noqa: BLE001 -- a device in trouble is why there is a ticket
        err = "%s: %s" % (type(exc).__name__, str(exc)[:200])
    low = {str(k).lower().replace("_", "").replace("-", "").replace(" ", ""): v
           for k, v in raw.items() if isinstance(v, (str, int))}

    def pick(*keys):
        return next((str(low[k]) for k in keys if low.get(k)), "")
    version = pick("firmwareversion", "firmware", "version", "platformversion")
    version = re.sub(r"^(\d+)-(\d+)-(\d+)$", r"\1.\2.\3", version)     # FortiADC writes 8-0-4
    build = re.sub(r"^build", "", str(low.get("build") or ""))
    if version and build and build not in version:
        version += " build %s" % build
    return {"product": {"fortiweb": "FortiWeb", "fortiadc": "FortiADC", "fortigate": "FortiGate",
                        "fortianalyzer": "FortiAnalyzer",
                        "fortiauthenticator": "FortiAuthenticator"}.get(
                            appliance.kind or "fortiweb", appliance.kind),
            "model": " ".join(x for x in (pick("modelname", "model", "platformtype"),
                                          pick("modelnumber")) if x) or appliance.model or "",
            "version": version or appliance.firmware or "",
            "serial": pick("serialnumber", "serial", "sn") or appliance.serial or "",
            "hostname": pick("hostname") or appliance.name}, raw, err


def logs(appliance, minutes: int, query: str) -> tuple[list, list]:
    """``([rows with their source], [what each source said])``."""
    from . import log_sources, scout_sources as S
    end = datetime.utcnow()
    start = end - timedelta(minutes=minutes)
    plan = [lambda: S._from_sentinel(appliance, query, start, end, LOG_ROWS),
            lambda: S._from_syslog(appliance, query, start, end, LOG_ROWS),
            lambda: S._from_faz(appliance, query, start, end, LOG_ROWS, 20.0)]
    plan += [lambda s=s: S._from_external(s, appliance, query, start, end, LOG_ROWS, 20.0)
             for s in log_sources.enabled_sources()]
    rows, said = [], []
    for ask in plan:
        try:
            r = ask()
        except Exception as exc:  # noqa: BLE001 -- one source never costs the others
            said.append("a log source failed: %s: %s" % (type(exc).__name__, str(exc)[:200]))
            continue
        got = r.get("rows") or []
        said.append("%s: %s" % (r.get("source") or r.get("name") or "source",
                                "%d lines" % len(got) if got else
                                r.get("detail") or r.get("status") or "nothing"))
        rows += [dict(x, _source=r.get("source") or r.get("name")) for x in got
                 if isinstance(x, dict)]
    return rows, said


def named(product: str, text: str) -> str:
    """*text* with the product in front, once: FortiWeb already writes "FortiWeb-KVM 8.0.8"."""
    return text if text.lower().startswith(product.lower()) else ("%s %s" % (product, text)).strip()


def ticket_text(who: dict, *, title: str, problem: str, since: str, impact: str, tried: str,
                index: list, hidden: list, minutes: int) -> str:
    def part(head, body, empty):
        return "%s\n%s\n" % (head, body.strip() or empty)
    lines = ["Subject: %s - %s" % (named(who["product"], who["version"]), title), "",
             "Product: %s" % named(who["product"], who["model"]),
             "Serial number: %s" % (who["serial"] or "not read"),
             "Firmware: %s" % (who["version"] or "not read"),
             "Hostname: %s" % who["hostname"], "",
             part("Problem description:", problem, "-"),
             part("Since when:", since, "Not known."),
             part("Impact:", impact, "Not stated."),
             part("Already tried:", tried, "Nothing yet."),
             "Attached files (collected on %s UTC):" % datetime.utcnow().strftime(
                 "%Y-%m-%d %H:%M")]
    lines += ["- %s: %s" % (i["File"], i["What it is"]) for i in index]
    lines += ["", "Passwords, keys and tokens are replaced by ***."]
    if hidden:
        lines.append("Replaced by labels (the same label is always the same value): %s."
                     % ", ".join("IP addresses" if w == "addresses" else w
                                 for w, h in HIDE_WORDS.items() if h in hidden))
    lines += ["Times in the log and change files are as each file says; the logs cover the last "
              "%d minutes." % minutes, "", "Please tell us which further output you need."]
    return "\n".join(lines) + "\n"


def build(appliance, client, *, run_id: int, title: str, problem: str, since: str, impact: str,
          tried: str, hide, minutes: int, days: int, query: str, commands, user,
          report=None) -> dict:
    """Collect, mask, write the ZIP. A part that fails is named in the index and
    does not stop the rest."""
    from . import diag_battery, settings_store, what_changed
    say = report or (lambda _t: None)
    hide = [h for h in HIDE if h in hide]
    snap = diag_battery.snapshot(appliance)
    mask = Masker(hide, secrets=(snap.password, getattr(appliance, "password", "")))
    files, index = [], []

    def add(name, what, body):
        files.append((name, body))
        index.append({"File": name, "What it is": what, "Size": len(body.encode())})
    say("reading the device")
    who, raw, err = identity(appliance, client)
    say("running the diagnostic commands")
    stats: dict = {}
    try:
        plan = diag_battery.plan(snap.kind, snap.firmware, commands)
        out = logcollect.collect(snap, snap.password, label="ticket", plan=plan, stats=stats,
                                 on_log=lambda line: say(mask.text(line)))
        try:
            told = out.read_text(encoding="utf-8", errors="replace")
            sn = re.search(r"^\s*Serial[- ]Number\s*:\s*(\S+)", told, re.I | re.M)
            who["serial"] = who["serial"] or (sn.group(1) if sn else "")   # FortiADC: only by SSH
            add("diagnostics.txt", "%d diagnostic commands (read only)" % stats.get("ran", 0),
                mask.text(told))
        finally:
            out.unlink(missing_ok=True)     # the masked copy in the ZIP is the one that stays
    except Exception as exc:  # noqa: BLE001 -- no SSH: the ticket still goes with the rest
        index.append({"File": "diagnostics.txt", "Size": 0, "What it is": "NOT in the package: "
                      + mask.text("%s: %s" % (type(exc).__name__, str(exc)[:200]))})
    add("device.json", "version, serial number and state of the device" + (
        " (it did not answer: %s)" % mask.text(err) if err else ""), mask.data(dict(who, raw=raw)))
    say("reading the logs")
    rows, said = logs(appliance, minutes, query)
    add("logs.txt", "%d log lines of the last %d minutes%s" % (
        len(rows), minutes, " with '%s'" % mask.text(query) if query else ""), mask.text(
            "\n".join(["# " + s for s in said] + [""] + [json.dumps(secret_mask.mask(r),
                                                                    default=str) for r in rows])))
    say("reading the last changes")
    now = datetime.utcnow()
    entries = what_changed.timeline(user, now - timedelta(days=days), now, [appliance.id])
    add("changes.txt", "%d changes and events of the last %d days" % (len(entries), days),
        mask.text(what_changed.as_text(entries, "What changed on %s (times: %s)" % (
            appliance.name, settings_store.tz_name()))))
    shown = [i for i in index if i["Size"]]
    text = mask.text(ticket_text(who, title=title, problem=problem, since=since, impact=impact,
                                 tried=tried, index=shown, hidden=hide, minutes=minutes))
    files.insert(0, ("ticket.txt", text))
    index.insert(0, {"File": "ticket.txt", "What it is": "the text for the ticket",
                     "Size": len(text.encode())})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("INDEX.txt", "\n".join("%-18s %9d bytes  %s" % (
            i["File"], i["Size"], i["What it is"]) for i in index) + "\n")
        for name, body in files:
            z.writestr(name, body)
    prune()
    name = file_name(run_id)
    (logcollect._diag_dir() / name).write_bytes(buf.getvalue())
    return {"file": name, "size": len(buf.getvalue()), "device": who, "rows": index,
            "text": text, "missing": [i["What it is"] for i in index if not i["Size"]],
            "logs": said}
