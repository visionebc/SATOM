"""Secret-shaped values out of text that is about to leave the node.

The support bundle carries journals, the full nginx config, host facts and
every check's output, and it is made to be attached to a ticket. ``.env`` is
never in it and ``show config`` masks its own secrets, but a journal line that
logged a URL with credentials, an Authorization header or a key does not ask
first. Every text file of the bundle passes through :func:`redact` before it
is packed (``execute support bundle``, which the console's Settings ›
Diagnostics also calls).

Deliberately NOT redacted: 40-hex strings. They are git commit ids on every
other line of these logs, and a bundle without them cannot be read.
"""
from __future__ import annotations

import re

_RULES = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                re.S), "[REDACTED PRIVATE KEY]"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*[\"']?(?:bearer|basic|token|digest)\s+)[^\s\"',]+"),
     r"\1[REDACTED]"),
    (re.compile(r"([a-z][a-z0-9+.-]*://[^/\s:@\"']+:)[^@\s/\"']+@"), r"\1[REDACTED]@"),
    (re.compile(r"(?i)\b([a-z0-9_.-]*(?:password|passwd|passphrase|secret|token|api[_-]?key"
                r"|fernet[_-]?key|private[_-]?key|cookie|session[_-]?id)[a-z0-9_.-]*"
                r"[\"']?\s*[:=]\s*[\"']?)([^\s\"',;&}]+)"), r"\1[REDACTED]"),
    (re.compile(r"\b[A-Za-z0-9_-]{43}="), "[REDACTED KEY]"),      # Fernet keys
    (re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat|glpat)_[A-Za-z0-9_]{20,}"), "[REDACTED TOKEN]"),
)


def redact(text: str) -> tuple[str, int]:
    """``(text, count)`` with every secret-shaped value replaced."""
    total = 0
    for rx, repl in _RULES:
        text, n = rx.subn(repl, text)
        total += n
    return text, total
