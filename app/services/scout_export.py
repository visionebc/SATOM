"""Scout's agents, skills and knowledge: listed in Settings, packed into one ZIP.

Settings > AI > Scout > Skills & knowledge shows what this module returns and
its button downloads :func:`bundle`. Nothing is copied into a second store:
the agents come from :mod:`scout_team`, the skills from :mod:`scout_skills` and
:mod:`sentinel.playbooks`, the knowledge from the stores :mod:`scout_knowledge` searches.

The export is what the PRODUCT knows, never what this installation has. The
API library records which appliance witnessed each endpoint; those names, and
the evidence ids next to them, are left out because the file leaves the node.
"""
from __future__ import annotations

import io
import json
import zipfile
from dataclasses import asdict
from datetime import datetime, timezone

from . import scout_knowledge as K
from . import scout_skills, scout_team

FORMAT = "satom.scout-export/1"


# --------------------------------------------------------------------------- #
#  skills                                                                       #
# --------------------------------------------------------------------------- #
def _sentinel_skills() -> list[dict]:
    """What Sentinel sends its model: the common part, then one per family."""
    from .sentinel import ai, playbooks
    base = "%s\n\n%s\n\nAssessments allowed: %s.\nRecommendations allowed: %s.\n\n" \
           "Answer schema:\n%s" % (
               ai.SYSTEM_PROMPT, playbooks.JUDGE, ", ".join(ai.ALLOWED_ASSESSMENTS),
               ", ".join(ai.ALLOWED_RECOMMENDATIONS), json.dumps(ai.RESPONSE_SCHEMA, indent=2))
    rows = [("sentinel-incident", "Sentinel incident analysis",
             "Every incident Sentinel asks its model about.", base)]
    rows += [(k, "Sentinel: " + p["title"],
              p.get("when") or "Added when the attack family of the incident is: %s." % ", ".join(p["families"]),
              p["guide"]) for k, p in playbooks.PLAYBOOKS.items()]
    return [{"key": k, "title": title, "used_by": ["Sentinel"], "tools": [], "when": when,
             "guide": guide, "triggers": []} for k, title, when, guide in rows]


def skills() -> list[dict]:
    return [{"key": k, "title": s["title"], "when": s["when"],
             "used_by": ["Scout"] + [a["label"] for a in scout_team.TEAM.values()
                                     if k in a["skills"]],
             "tools": list(s["tools"]), "guide": s["guide"],
             "triggers": list(s["triggers"])}
            for k, s in scout_skills.SKILLS.items()] + _sentinel_skills()


def agents() -> list[dict]:
    """Scout and its built-in specialists. ``active`` is this node's state and
    ``off`` says which setting turns it on."""
    from . import advisor
    from .sentinel import ai
    scout_on = advisor.enabled()
    team_on = scout_on and advisor.tools_enabled()
    off = "" if team_on else ("Turn on Allow read-only tool calls (Providers)." if scout_on
                              else "Turn on Scout (Providers).")
    rows = [{"key": "scout", "label": "Scout", "lead": True, "active": scout_on,
             "off": "" if scout_on else off,
             "does": "Talks to the operator. Answers a question of one kind with that kind's "
                     "skill; splits a larger one between the specialists, compares their "
                     "reports and gives the final answer. Sentinel leads the security ones.",
             "skills": list(scout_skills.SKILLS), "tools": list(advisor.TOOLS) + ["ask_agent"]}]
    rows += [{"key": k, "label": a["label"], "lead": False, "active": team_on, "off": off,
              "does": a["does"], "skills": list(a["skills"]), "tools": scout_team.tools_of(k)}
             for k, a in scout_team.TEAM.items()]
    rows.append({
        "key": "sentinel-opinion", "label": "Sentinel (own incidents)", "lead": False,
        "active": ai.enabled(),
        "off": "" if ai.enabled() else "Turn on AI narrative and set its endpoint "
                                       "(Settings > AI > Sentinel).",
        "does": "Works without Scout: reads each incident Sentinel opens above its score "
                "floor, and each machine learning detection, and writes an opinion on it. It never changes the score or the action.",
        "skills": [s["key"] for s in _sentinel_skills()], "tools": []})
    return rows


def _skill_md(s: dict, tools: dict) -> str:
    out = ["---", "name: " + s["key"],
           "description: " + json.dumps("%s. %s" % (s["title"], s["when"])), "---", "",
           "# " + s["title"], "", "Used by: " + ", ".join(s["used_by"]), "", "## Procedure", "", s["guide"]]
    if s["tools"]:
        out += ["", "## Tools", ""]
        out += ["- `%s(%s)`: %s" % (t, ", ".join(tools[t]["params"]), tools[t]["description"])
                for t in s["tools"]]
    if s["triggers"]:
        out += ["", "## Words that select it (regular expressions)", "", "```",
                *s["triggers"], "```"]
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- #
#  knowledge: one row generator per store                                       #
# --------------------------------------------------------------------------- #
def _doc_rows():
    corpus = K._docs_corpus()
    for d in corpus.payloads if corpus else ():
        yield {"title": d.get("t"), "section": d.get("h"), "category": d.get("c"),
               "keywords": d.get("k"), "summary": d.get("s"), "text": d.get("x"),
               "page": d["u"]}


def _page_rows():
    from . import concept_map
    for cluster in concept_map.build(K._user()):
        for p in cluster["pages"]:
            yield {"page": p["label"], "area": cluster["label"], "what": p["blurb"],
                   "keywords": p["keywords"], "url": p["href"], "permission": p["permission"]}


def _layouts():
    from . import gui_pages, gui_products, gui_store
    for product in gui_products.PRODUCTS:
        for page in gui_pages.page_ids(product):
            for c in gui_store.candidates(product, page):
                yield product, page, c


def _gui_rows():
    from . import gui_store
    for product, page, c in _layouts():
        tpl = gui_store.view_template(c)
        yield {"product": product, "version": c["version"], "build": c["build"], "page": page,
               "menu": list(tpl.get("menu_path") or [page]), "endpoint": tpl.get("endpoint") or "",
               "tabs": K._view_labels(tpl),
               "fields": [{k: f[k] for k in ("key", "label", "kind", "help") if f.get(k)}
                          for f in K._gui_fields(tpl)]}


def _measured_builds():
    """Builds read off a device. A vendor-documented version is not measured,
    and Scout does not answer from it as if it were."""
    from . import api_library, gui_products
    for product in gui_products.PRODUCTS:
        for b in api_library.builds(product):
            if b["measured"] and not b["vendor_only"] and not b["line_only"]:
                yield product, b


def _api_rows():
    for product, b in _measured_builds():
        for path, rec in K._channels(product, b["version"]).items():
            a = rec.get("attrs") or {}
            yield {"product": product, "version": b["version"], "build": b["build"],
                   "object": path, "urn": rec.get("urn") or "", "channel": rec.get("channel"),
                   "rest": rec.get("rest_verdict"), "cli": a.get("cli_path") or "",
                   "kind": a.get("kind") or "", "mkey": a.get("mkey") or "",
                   "fields": {n: {k: v for k, v in (
                       ("channel", f.get("channel")),
                       ("type", (f.get("attrs") or {}).get("cli_type")),
                       ("range", (f.get("attrs") or {}).get("range")),
                       ("references", (f.get("attrs") or {}).get("datasource"))) if v}
                       for n, f in (rec.get("fields") or {}).items()}}


def _notes_db():
    from . import release_corpus, release_notes
    return release_notes.load_db(root=release_corpus.root())


def _note_rows():
    db = _notes_db()
    if db:
        for kind, rows in (("issue", db.issues), ("section", db.sections)):
            for r in rows:
                yield {"kind": kind, **asdict(r)}


def _count(rows) -> int:
    return sum(1 for _ in rows)


#: key, title, what it holds, the tools that read it, rows, count for the page
#: (cheap: the page must not build the whole export), unit of that count.
SOURCES = (
    ("documentation", "SATOM manual", "Every section of the Documentation Center on this node.",
     ("docs_search",), _doc_rows, lambda: _count(_doc_rows()), "sections"),
    ("satom-pages", "SATOM pages", "What each page of the console does and who may open it.",
     ("find_in_satom",), _page_rows, lambda: _count(_page_rows()), "pages"),
    ("fortinet-gui", "Fortinet menus and fields",
     "Menu path, tabs and dialog fields of each appliance GUI, measured per build.",
     ("where_in_fortinet", "object_schema"), _gui_rows, lambda: _count(_layouts()), "page layouts"),
    ("fortinet-api", "Fortinet objects and API",
     "Objects and fields of each measured build, and whether REST or the CLI writes them.",
     ("object_schema", "api_lookup"), _api_rows, lambda: _count(_measured_builds()), "builds"),
    ("release-notes", "Fortinet release notes",
     "Known and resolved issues and upgrade notes, from the signed knowledge packs.",
     ("release_notes",), _note_rows, lambda: _count(_note_rows()), "entries"),
)


def overview() -> dict:
    return {"agents": agents(), "skills": skills(),
            "sources": [{"key": key, "title": title, "what": what, "tools": list(tools),
                         "count": count(), "unit": unit}
                        for key, title, what, tools, _rows, count, unit in SOURCES]}


# --------------------------------------------------------------------------- #
#  the ZIP                                                                      #
# --------------------------------------------------------------------------- #
README = """# Scout skills and knowledge

Exported from SATOM %(version)s on %(at)s.

- `agents.json`: Scout and its specialists, what each one does, its skills, its
  tools and the instructions it gets.
- `skills/<name>/SKILL.md`: one procedure per kind of question, with its tools.
- `tools.json`: every read-only tool Scout can call. The tools run inside SATOM;
  another assistant needs its own equivalent.
- `knowledge/*.jsonl`: the knowledge, one JSON object per line. There are no
  vectors: SATOM searches words. To load it into a vector store, embed each line.
- `knowledge/vocabulary.json`: synonyms, and Spanish words with their English term.
- `manifest.json`: the number of lines of each file.

Your appliances, logs, conversations and API keys are not in this file.
Fortinet release notes and field help texts belong to Fortinet.
"""


def bundle() -> tuple[bytes, dict]:
    """``(zip bytes, manifest)``. A store that cannot be read raises: a short
    export that looks complete is worse than an error."""
    from ..version import app_version
    from .advisor import tools_catalog
    listed = skills()
    catalog = tools_catalog()
    tools = {t["name"]: t for t in catalog}
    manifest = {"format": FORMAT, "satom_version": app_version(),
                "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "skills": [s["key"] for s in listed], "knowledge": {}}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.md", README % {"version": manifest["satom_version"],
                                          "at": manifest["exported_at"]})
        for s in listed:
            z.writestr("skills/%s/SKILL.md" % s["key"], _skill_md(s, tools))
        z.writestr("agents.json", json.dumps(
            [{**{k: a[k] for k in ("key", "label", "lead", "does", "skills", "tools")},
              "instructions": scout_team.system_for(a["key"])
              if a["key"] in scout_team.TEAM else ""} for a in agents()],
            indent=2, ensure_ascii=False))
        z.writestr("tools.json", json.dumps(catalog, indent=2, ensure_ascii=False))
        z.writestr("knowledge/vocabulary.json",
                   json.dumps(K._synonyms(), indent=2, ensure_ascii=False))
        for key, _title, _what, _tools, rows, _count_fn, _unit in SOURCES:
            n = 0
            with z.open("knowledge/%s.jsonl" % key, "w") as fh:
                for row in rows():
                    fh.write((json.dumps(row, ensure_ascii=False) + "\n").encode("utf-8"))
                    n += 1
            manifest["knowledge"][key] = n
        z.writestr("manifest.json", json.dumps(manifest, indent=2))
    return buf.getvalue(), manifest


__all__ = ["FORMAT", "SOURCES", "agents", "bundle", "overview", "skills"]
