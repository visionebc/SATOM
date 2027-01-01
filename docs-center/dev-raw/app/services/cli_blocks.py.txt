"""FortiWeb CLI text -> objects. Reads ``config <table>``, ``edit <name>``, ``set``, ``unset``, ``next``
and ``end``, nothing else, and sends nothing.

Not ``device_faults.parse_cli_object``: that one reads what a device printed and leaves out the rows
of an object and values of several lines; here both are the content."""
from __future__ import annotations


def _statements(text: str) -> list[list[str]]:
    """One list of words per line. A quoted value may span lines; a backslash keeps the next sign."""
    out, words, word, quoted, i = [], [], None, False, 0
    text += "\n"
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 2 < len(text):
            word, i = (word or "") + text[i + 1], i + 2
            continue
        if c == '"':
            word, quoted = word or "", not quoted
        elif c.isspace() and not quoted:
            if word is not None:
                words.append(word)
            word = None
            if c == "\n" and words:
                out.append(words)
                words = []
        elif c == "#" and not quoted and not words and word is None:
            i = text.index("\n", i)                 # a comment line
            continue
        else:
            word = (word or "") + c
        i += 1
    if quoted:
        raise ValueError("a quotation mark is not closed")
    return out


def parse(text: str) -> list[dict]:
    """``[{"table", "name", "fields", "rows": [the same again]}]``, one for each ``edit``. Raises
    ``ValueError`` with the line that cannot be read."""
    top, stack = [], []                             # stack: ("config", table, list) and ("edit", entry)
    for words in _statements(str(text or "")):
        verb, args = words[0], words[1:]
        kind = stack[-1][0] if stack else ""
        if verb == "config" and args and kind != "config":
            stack.append(("config", " ".join(args), stack[-1][1]["rows"] if stack else top))
        elif verb == "edit" and len(args) == 1 and kind == "config":
            entry = {"table": stack[-1][1], "name": args[0], "fields": {}, "rows": []}
            stack[-1][2].append(entry)
            stack.append(("edit", entry))
        elif verb == "set" and len(args) > 1 and kind == "edit":
            stack[-1][1]["fields"][args[0]] = " ".join(args[1:])
        elif verb == "unset" and len(args) == 1 and kind == "edit":
            stack[-1][1]["fields"].pop(args[0], None)
        elif verb == "next" and not args and kind == "edit":
            stack.pop()
        elif verb == "end" and not args and stack:
            if kind == "edit":                      # "end" also closes an open "edit"
                stack.pop()
            stack.pop()
        else:
            raise ValueError("this line cannot be read: %s" % " ".join(words)[:120])
    if stack:
        raise ValueError("an “end” is missing")
    return top
