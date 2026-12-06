"""Scout's knowledge tools: how SATOM and the appliances are built.

:mod:`scout_sources` and the advisor's device tools answer *"what is
happening"* (health, metrics, logs, jobs). This module answers *"how is it
built and how do I do it"*: where a page lives in SATOM, where a setting
lives in the Fortinet GUI, which fields an object has and which channel
writes them, which REST endpoint serves it, and what the documentation says.
It is the knowledge an operator would otherwise look up in five places.

Every answer comes from a store SATOM already keeps -- none of it is a second
copy:

* the Concept Map (:mod:`concept_map`) for SATOM's own pages;
* the GUI layouts measured on lab devices (:mod:`gui_pages`, ``gui_store``)
  for the Fortinet menu, tabs and dialog fields;
* the API library (:mod:`api_library`) for endpoints and fields per build,
  with the REST / CLI channel of every field (``channels_at``);
* "Not in GUI, but in CLI" (:mod:`not_in_gui`) for what the GUI hides;
* the Documentation Center's own search index (``docs-center/
  search-index.json``) for the manual.

Rules that are load-bearing
---------------------------
* **The appliance's exact build, never a neighbour.** Device questions take
  an ``appliance_id``; the build is read off the appliance and every lookup
  is made for THAT build. An unmeasured build says ``unmeasured`` -- it never
  borrows another build's fields, because a field 8.0.8 has and 7.6.8 rejects
  is exactly the mistake an assistant would otherwise make with confidence.
* **Every answer says where it comes from.** Layout origin (measured build
  and closeness), library status, ``source: documentation``. A documentation
  hit is documentation, not a reading from a device.
* **The operator's own view.** The appliance must be visible in the ADOM and
  each tool applies the permission of the page that shows the same data
  (``protection.view`` for the Fortinet GUI pages, ``registry.view`` for the
  API Explorer). SATOM links are listed only when the operator may open them.
* **Nothing here talks to an appliance and nothing writes.** It reads files
  and tables; Scout still only points at the page where the operator acts.
* **Capped.** Hits, fields and text are clipped; a clipped list says so.
"""
from __future__ import annotations

import json
import math
import re
import threading
import time
from collections import Counter

MAX_HITS = 10
DEFAULT_HITS = 5
MAX_FIELDS = 60
MAX_TEXT = 300
SNIPPET = 500
#: per-(product, firmware) corpora are rebuilt after this many seconds, so a
#: knowledge pack imported while the process runs is seen without a restart
CORPUS_TTL_S = 300

DOC_NOTE = ("Documentation of SATOM (the Documentation Center of this node), "
            "not a reading from any appliance.")
UNMEASURED_NOTE = ("SATOM has no measurement of this build, so it cannot say which "
                   "objects and fields it has. It does not borrow another build's "
                   "schema. Ask an administrator to run the API library harvest "
                   "for this appliance (Settings > API Library).")

CHANNEL_TEXT = {
    "both": "REST and CLI",
    "rest_only": "REST only",
    "cli_only": "CLI only (SATOM writes it over SSH)",
    "hidden": "CLI only, hidden (shown by 'show full-configuration' only)",
    "unknown": "not measured on this build",
}

# ---------------------------------------------------------------------------
# text search: one small BM25F for every corpus here
# ---------------------------------------------------------------------------

_WORD = re.compile(r"[a-z0-9]+")
STOPWORDS = frozenset(
    # English
    "a an and are as at be by can do does for from how i in into is it its "
    "me my of on or the to what where which who with you your this that "
    "there set setting settings configure configured change enable disable "
    "find show page "
    # Spanish: operators ask in their own language (accents are folded first)
    "el la los las un una unos unas de del al en y o que como donde cual "
    "cuales quien para por con sin se su sus mi mis tu es son esta este "
    "estos estas eso esa hay tiene tienen lo le les me te nos ya muy mas "
    "puedo puede hago hacer dame dime quiero necesito configuro configurar "
    "configuracion cambiar cambio activar desactivar habilitar ver buscar "
    "pagina".split())


def stem(word: str) -> str:
    """Plural-insensitive: ``policies`` = ``policy``, ``rules`` = ``rule``;
    and ``-ing``-insensitive for words of 7+ letters: ``limiting`` = ``limit``,
    ``logging`` = ``log``, ``scanning`` = ``scan`` (the question says "rate
    limiting", the GUI says "Access Limit"). Applied to the question and to
    every corpus alike, so a word whose stem is odd (``routing`` -> ``rout``)
    still meets itself."""
    if len(word) >= 7 and word.endswith("ing"):
        w = word[:-3]
        if len(w) >= 3 and w[-1] == w[-2] and w[-1] not in "aeiouls":
            w = w[:-1]
        return w
    if len(word) > 4 and word.endswith("ies"):
        return word[:-3] + "y"
    if len(word) > 3 and word.endswith("s") and not word.endswith(("ss", "us", "is")):
        return word[:-1]
    return word


def _fold(text) -> str:
    """Lower case without accents: ``Cómo`` = ``como``, ``límite`` = ``limite``."""
    import unicodedata
    s = unicodedata.normalize("NFKD", str(text or "").lower())
    return "".join(ch for ch in s if not unicodedata.combining(ch))


def terms(text, *, keep_stop: bool = False) -> list:
    words = _WORD.findall(_fold(text))
    return [stem(w) for w in words if keep_stop or w not in STOPWORDS]


class Corpus:
    """BM25 over documents made of weighted fields.

    ``docs`` is a list of ``(payload, [(text, weight), ...])``. A term found
    in a heavier field (a menu label) counts more than one in a help text.
    """

    K1 = 1.2
    B = 0.75

    def __init__(self, docs, synonyms=None):
        self.payloads = []
        self.tfs = []
        self.lens = []
        df: Counter = Counter()
        for payload, fields in docs:
            tf: Counter = Counter()
            for text, weight in fields:
                for t in terms(text, keep_stop=True):
                    tf[t] += weight
            self.payloads.append(payload)
            self.tfs.append(tf)
            self.lens.append(sum(tf.values()) or 1.0)
            df.update(tf.keys())
        self.n = len(self.payloads)
        self.avg = (sum(self.lens) / self.n) if self.n else 1.0
        self.idf = {t: math.log(1 + (self.n - c + 0.5) / (c + 0.5)) for t, c in df.items()}
        self.synonyms = synonyms or {}
        # single-word keys, stemmed like the query ("copia de seguridad" cannot
        # be one query word, so a multi-word key would never fire)
        self._syn: dict = {}
        for word, alts in self.synonyms.items():
            key = terms(word, keep_stop=True)
            if len(key) == 1:
                self._syn.setdefault(key[0], []).extend(alts)

    def expand(self, query) -> list:
        """One ``{term: weight}`` group per query word: the word (1.0) and its
        synonyms (0.5). A group is covered when any of its terms matches."""
        words = terms(query) or terms(query, keep_stop=True)  # "how to" still searches
        groups, seen = [], set()
        for w in words:
            if w in seen:
                continue
            seen.add(w)
            g = {w: 1.0}
            for alt in self._syn.get(w, ()):
                for t in terms(alt):
                    g.setdefault(t, 0.5)
            groups.append(g)
        return groups

    def search(self, query, limit: int = DEFAULT_HITS, min_cover: float = 0.0) -> list:
        """``[(score, payload, matched_terms)]`` best first. ``min_cover`` = the
        share of the query's words a document must match (itself or a synonym)."""
        groups = self.expand(query)
        out = []
        for i, tf in enumerate(self.tfs):
            score, hit, covered = 0.0, set(), 0
            norm = self.K1 * (1 - self.B + self.B * self.lens[i] / self.avg)
            for g in groups:
                best = 0.0
                for t, w in g.items():
                    f = tf.get(t)
                    if not f:
                        continue
                    hit.add(t)
                    best = max(best, w * self.idf.get(t, 0.0) * f * (self.K1 + 1) / (f + norm))
                if best:
                    covered += 1
                    score += best
            if not score:
                continue
            cover = covered / len(groups) if groups else 1.0
            if cover < min_cover:
                continue
            # a document matching every word beats one matching a frequent word often
            out.append((score * (0.5 + cover), self.payloads[i], hit))
        out.sort(key=lambda r: -r[0])
        return out[:limit]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _clip(v, n: int = MAX_TEXT) -> str:
    from .secret_scan import redact
    s = redact(str(v if v is not None else "")).strip()
    return s if len(s) <= n else s[:n] + "…"


def _limit(v, default: int = DEFAULT_HITS, hi: int = MAX_HITS) -> int:
    try:
        return max(1, min(int(v), hi))
    except (TypeError, ValueError):
        return default


def _user():
    from flask_login import current_user
    return current_user


def _may(perm: str) -> bool:
    from ..rbac import has_permission
    return bool(has_permission(_user(), perm))


def _need_any(*perms: str) -> None:
    if not any(_may(p) for p in perms):
        raise PermissionError("your account lacks the %s permission, so Scout cannot "
                              "read this for you" % " or ".join("'%s'" % p for p in perms))


def _appliance(appliance_id):
    from werkzeug.exceptions import NotFound
    from ..models import visible_appliance_or_404
    try:
        aid = int(appliance_id)
    except (TypeError, ValueError):
        raise ValueError("appliance_id must be the number list_appliances returns") from None
    try:
        return visible_appliance_or_404(aid)
    except NotFound:
        # said so the model can recover, instead of an HTTP page text
        raise LookupError("appliance %d is not visible in this ADOM; call list_appliances "
                          "for the ids you can use" % aid) from None


_CACHE: dict = {}
_CACHE_LOCK = threading.Lock()


def _cached(key, build):
    now = time.monotonic()
    with _CACHE_LOCK:
        hit = _CACHE.get(key)
        if hit and now - hit[0] < CORPUS_TTL_S:
            return hit[1]
    value = build()
    with _CACHE_LOCK:
        _CACHE[key] = (now, value)
    return value


def clear_cache() -> None:
    with _CACHE_LOCK:
        _CACHE.clear()


def _no_match(**extra) -> dict:
    return {"status": "no_match", "results": [], **extra}


# ---------------------------------------------------------------------------
# docs_search -- the Documentation Center
# ---------------------------------------------------------------------------

def _docs_index_path():
    from .doc_publication import DOCS_CENTER_DIR
    return DOCS_CENTER_DIR / "search-index.json"


def _docs_corpus():
    path = _docs_index_path()
    try:
        st = path.stat()
    except OSError:
        return None

    def build():
        data = json.loads(path.read_text(encoding="utf-8"))
        docs = []
        for d in data.get("docs") or []:
            if not isinstance(d, dict) or not d.get("u"):
                continue
            docs.append((d, [(d.get("t"), 3.0), (d.get("h"), 2.5), (d.get("k"), 2.0),
                             (d.get("s"), 1.5), (d.get("c"), 0.5), (d.get("x"), 1.0)]))
        syn = {k: list(v) for k, v in (data.get("syn") or {}).items()}
        for table in (FORTINET_SYNONYMS, SPANISH_TERMS):
            for k, alts in table.items():
                syn[k] = syn.get(k, []) + [a for a in alts if a not in syn.get(k, [])]
        corpus = Corpus(docs, synonyms=syn)
        corpus.synonyms = data.get("syn") or {}   # the index's own table, for the others
        return corpus

    return _cached(("docs", str(path), st.st_mtime_ns, st.st_size), build)


#: Words an operator uses for what the Fortinet GUI names otherwise. Added to
#: the Documentation Center's own synonym table (``syn`` of its index). A
#: synonym widens the search; the FIRST alternative is the GUI's own name for
#: the thing, so a menu entry named that way moves up (:func:`leaf_boost`).
FORTINET_SYNONYMS: dict = {
    "rate": ["access limit", "flood prevention"],
    "throttle": ["access limit", "flood prevention"],
    "throttling": ["access limit", "flood prevention"],
    "ddos": ["dos", "flood prevention"],
    "letsencrypt": ["acme"],
    "mfa": ["two factor"],
    "2fa": ["two factor"],
    "otp": ["token", "two factor"],
    "ha": ["high availability"],
    "vip": ["virtual ip"],
    "ssl": ["certificate", "tls"],
    "tls": ["ssl"],
    "blacklist": ["block list", "blocklist"],
    "whitelist": ["allow list", "trusted"],
    "lb": ["load balance", "server pool"],
    "backend": ["server pool"],
}


#: Spanish words of a question -> the English the manual and the Fortinet GUI
#: use (the operators of this product ask in Spanish; the product is English).
#: Vocabulary for the search only, like the synonyms above.
SPANISH_TERMS: dict = {
    "agregar": ["add"], "agrego": ["add"], "anadir": ["add"], "crear": ["create", "add"],
    "nuevo": ["new"], "nueva": ["new"], "borrar": ["delete"], "eliminar": ["delete"],
    "paso": ["step"], "enlace": ["link"], "equipo": ["appliance", "device"],
    "dispositivo": ["device", "appliance"], "certificado": ["certificate"],
    "politica": ["policy"], "regla": ["rule"], "limite": ["limit"],
    "peticion": ["request"], "solicitud": ["request"], "campo": ["field"],
    "respaldo": ["backup"], "copia": ["backup"], "restaurar": ["restore"],
    "usuario": ["user"], "contrasena": ["password"], "perfil": ["profile"],
    "permiso": ["permission"], "registro": ["log"], "bitacora": ["log"],
    "firma": ["signature"], "excepcion": ["exception"], "servidor": ["server"],
    "grupo": ["group", "pool"], "actualizar": ["update", "upgrade"],
    "actualizacion": ["update", "upgrade"], "alerta": ["alert"], "correo": ["email", "mail"],
    "monitoreo": ["monitoring"], "metrica": ["metric"], "programar": ["schedule"],
    "tarea": ["job", "task"], "flota": ["fleet"], "red": ["network"],
    "interfaz": ["interface"], "ruta": ["route"], "puerto": ["port"],
    "proteccion": ["protection"], "ataque": ["attack"], "bloqueo": ["block"],
    "bloquear": ["block"], "documentacion": ["documentation", "docs"],
    "manual": ["documentation"], "guia": ["guide"], "menu": ["menu"],
    "cluster": ["cluster", "high availability"], "licencia": ["license"],
}


def _synonyms() -> dict:
    corpus = _docs_corpus()
    merged = {k: list(v) for k, v in (corpus.synonyms if corpus else {}).items()}
    for table in (FORTINET_SYNONYMS, SPANISH_TERMS):
        for k, alts in table.items():
            merged.setdefault(k, [])
            merged[k] = merged[k] + [a for a in alts if a not in merged[k]]
    return merged


def docs_search(query: str, limit: int = DEFAULT_HITS) -> dict:
    """The Documentation Center sections that answer ``query``.

    Each hit is one section (a heading of an article) with its link on this
    node. At most two sections of the same article, so one long article
    cannot fill the list."""
    limit = _limit(limit)
    corpus = _docs_corpus()
    if corpus is None:
        return {"status": "not_installed", "source": "documentation", "results": [],
                "note": "This node has no Documentation Center build (docs-center/), "
                        "so there is nothing to search. It ships with every update."}
    if not terms(query, keep_stop=True):
        raise ValueError("query is empty")
    results = _docs_hits(corpus, query, limit)
    if not results:
        return _no_match(source="documentation", note=DOC_NOTE)
    return {"status": "ok", "source": "documentation", "note": DOC_NOTE, "results": results}


def _docs_hits(corpus, query, limit: int, min_cover: float = 0.0) -> list:
    from .doc_publication import MANUAL_PREFIX
    per_page: Counter = Counter()
    results = []
    for score, d, _hit in corpus.search(query, limit=limit * 4, min_cover=min_cover):
        page = d["u"].split("#", 1)[0]
        if per_page[page] >= 2:
            continue
        per_page[page] += 1
        results.append({
            "title": _clip(d.get("t"), 120), "section": _clip(d.get("h"), 160),
            "category": _clip(d.get("c"), 60),
            "url": "%s/docs-center/%s" % (MANUAL_PREFIX, d["u"]),
            "summary": _clip(d.get("s"), MAX_TEXT),
            "text": _clip(d.get("x"), SNIPPET),
            "score": round(score, 2)})
        if len(results) >= limit:
            break
    return results


# ---------------------------------------------------------------------------
# find_in_satom -- SATOM's own pages (the Concept Map)
# ---------------------------------------------------------------------------

def find_in_satom(query: str, limit: int = DEFAULT_HITS) -> dict:
    """SATOM pages for a task, from the Concept Map, filtered to the pages the
    operator may open (the map's own rule): Scout never sends anyone to a 403."""
    limit = _limit(limit)
    if not terms(query, keep_stop=True):
        raise ValueError("query is empty")
    results = _page_hits(query, limit)
    if not results:
        return _no_match(note="No SATOM page you can open matches; try other words, "
                              "or docs_search.")
    return {"status": "ok", "source": "satom_concept_map", "results": results}


def _page_hits(query, limit: int, min_cover: float = 0.0) -> list:
    from . import concept_map
    docs = []
    for cluster in concept_map.build(_user()):
        for p in cluster["pages"]:
            docs.append(({"page": p["label"], "url": p["href"], "what": p["blurb"],
                          "area": cluster.get("label") or cluster.get("key"),
                          "permission": p.get("permission")},
                         [(p["label"], 3.0), (p["keywords"], 2.0), (p["blurb"], 1.5),
                          (cluster.get("label"), 1.0)]))
    hits = Corpus(docs, synonyms=_synonyms()).search(query, limit=limit, min_cover=min_cover)
    return [{**p, "score": round(s, 2)} for s, p, _h in hits]


# ---------------------------------------------------------------------------
# prefetch -- what SATOM looks up before the model answers a how-to question
# ---------------------------------------------------------------------------

#: Words that make a message a how-to / where-is question (folded, no accents).
#: A diagnosis ("report 12 says layer 6, why?") gets no prefetch: the manual
#: next to device evidence is noise the model may quote as evidence.
HOWTO_WORDS = frozenset(
    "how where which steps step add create configure setup enable menu field fields "
    "endpoint api documentation docs manual guide "
    "como donde cual cuales pasos paso configurar configuro agregar agrego anadir "
    "crear creo habilitar activar menu campo campos documentacion manual guia "
    "enlace".split())
PREFETCH_DOCS = 3
PREFETCH_PAGES = 3
#: a hit must match this share of the question's words (itself or a synonym)
PREFETCH_MIN_COVER = 0.3
PREFETCH_GUI = 3
#: appliances a question may name and still get their GUI looked up
PREFETCH_APPLIANCES = 2
PREFETCH_LABEL = ("SATOM knowledge looked up for this question (the Documentation "
                  "Center, SATOM pages you may open, and the measured Fortinet GUI "
                  "of the appliances the question names; documentation and measured "
                  "layouts, not device state; not all of it may be relevant)")


def is_howto(text) -> bool:
    return bool(set(_WORD.findall(_fold(text))) & HOWTO_WORDS)


def _named_appliances(text) -> list:
    """Appliances the question names by their exact SATOM name, among the
    ones this user sees in this ADOM (``fortiweb2`` does not name
    ``fortiweb21``)."""
    from ..models import Appliance, visible_appliances
    words = set(re.findall(r"[a-z0-9][a-z0-9._-]*[a-z0-9]|[a-z0-9]", _fold(text)))
    if not words:
        return []
    out = []
    for ap in visible_appliances(user=_user()).order_by(Appliance.id).all():
        if _fold(ap.name or "") in words:
            out.append(ap)
            if len(out) >= PREFETCH_APPLIANCES:
                break
    return out


def _gui_prefetch(text) -> list:
    """``where_in_fortinet`` of each appliance the question names, when the
    user may read protection data: the measured menu path, not a model's
    guess (measured 2026-11-29: qwen3:14b, asked where the rate limit is on
    fortiweb21, invented "Policy > Web Protection > Protection Profiles" and
    printed a tool call with a placeholder appliance id)."""
    if not _may("protection.view"):
        return []
    named = _named_appliances(text)
    out = []
    for ap in named:
        # the name is one token of the question (a hyphen included): take it out
        # whole, or "fw-new" would still search for "fw" and "new"
        name = re.escape(_fold(ap.name))
        q = re.sub(r"(?<![a-z0-9._-])%s(?![a-z0-9._-]*[a-z0-9])" % name, " ", _fold(text))
        try:
            r = where_in_fortinet(ap.id, q, limit=PREFETCH_GUI)
        except (ValueError, LookupError, PermissionError):
            continue
        if r.get("status") != "ok":
            continue
        out.append({"appliance": r["appliance"], "appliance_id": ap.id,
                    "product": r.get("product"), "firmware": r.get("firmware"),
                    "results": [{k: x.get(k) for k in ("menu", "page", "tabs",
                                                       "matched_fields", "satom_url", "layout")}
                                for x in r["results"]]})
    return out


def prefetch(text) -> dict | None:
    """The manual sections and SATOM pages that match a how-to question, looked
    up BEFORE the model answers -- a model that never calls a tool (measured
    2026-11-29 with qwen2.5-coder:32b: it invented an "Applications" page and a
    placeholder URL) still answers from the real manual. ``None`` when the
    message is not a how-to question or nothing matches well enough. Never
    raises: a failed lookup must not cost the operator the answer."""
    try:
        if not text or not is_howto(text):
            return None
        corpus = _docs_corpus()
        docs = _docs_hits(corpus, text, PREFETCH_DOCS, PREFETCH_MIN_COVER) if corpus else []
        pages = _page_hits(text, PREFETCH_PAGES, PREFETCH_MIN_COVER)
    except Exception:  # noqa: BLE001 -- context is optional, the answer is not
        return None
    try:
        gui = _gui_prefetch(text)
    except Exception:  # noqa: BLE001 -- same: the manual alone is still worth sending
        gui = []
    if not docs and not pages and not gui:
        return None
    for d in docs:
        d.pop("score", None)
        d["text"] = _clip(d.get("text"), MAX_TEXT)
    for p in pages:
        p.pop("score", None)
    out = {"satom_pages": pages, "documentation": docs}
    if gui:
        out["fortinet_gui"] = gui
    return out


# ---------------------------------------------------------------------------
# the Fortinet GUI of one appliance (measured layouts)
# ---------------------------------------------------------------------------

def _gui_fields(tpl: dict) -> list:
    """``[{key, label, help, kind, ...}]`` of every dialog field, GUI order."""
    out, seen = [], set()
    for _name, d in (tpl.get("dialogs") or {}).items():
        for b in d.get("blocks") or []:
            for f in b.get("fields") or []:
                key = f.get("key")
                if not key or key in seen:
                    continue
                seen.add(key)
                out.append(f)
    return out


def _view_labels(tpl: dict) -> list:
    from . import gui_pages
    out = []
    for i, v in enumerate(gui_pages.views(tpl)):
        try:
            label = gui_pages.tab_label(tpl, v, i)
        except Exception:  # noqa: BLE001 -- a label is decoration, never a failure
            label = v.get("label") or ""
        out.append({"tab": label or "", "endpoint": v.get("endpoint") or ""})
    return out


def _satom_page_url(appliance, entry: dict) -> str | None:
    from flask import url_for
    if not _may("protection.view"):
        return None
    try:
        if entry.get("special"):
            return url_for(entry["special"], appliance_id=appliance.id)
        return url_for("workspace.fwgui_list", appliance_id=appliance.id, page=entry["page"])
    except Exception:  # noqa: BLE001 -- no route: no link, the menu path still answers
        return None


def _gui_corpus(appliance):
    """``(corpus, firmware, product)`` of the pages this appliance's build has."""
    from . import gui_pages, gui_products, gui_store
    product = gui_products.product_of(appliance)
    if product is None:
        return None, "", None
    fw = gui_store.firmware_of(appliance) or ""

    def build():
        docs = []
        for e in gui_pages.entries(fw, product):
            tpl, _m = gui_pages.template(e["page"], fw, product)
            if not tpl:
                continue
            fields = _gui_fields(tpl)
            views = _view_labels(tpl)
            cols = [c.get("label") for v in gui_pages.views(tpl)
                    for c in (v.get("columns") or []) if isinstance(c, dict)]
            docs.append(({"entry": e, "tpl": tpl, "fields": fields, "views": views},
                         [(" ".join(e["path"]), 4.0), (e["page"], 2.0),
                          (" ".join(v["tab"] for v in views), 2.5),
                          (" ".join(str(f.get("label") or "") for f in fields), 2.0),
                          (" ".join(str(f.get("key") or "") for f in fields), 1.5),
                          (" ".join(str(c or "") for c in cols), 1.5),
                          (" ".join([e.get("endpoint") or ""] + [v["endpoint"] for v in views]), 1.5),
                          (" ".join(str(f.get("help") or "") for f in fields), 0.5)]))
        return Corpus(docs, synonyms=_synonyms())

    return _cached(("gui", product, fw), build), fw, product


def leaf_boost(query, leaf) -> float:
    """How much a hit whose menu entry IS the question moves up: ``server
    policy`` is the page *Server Policy*, not *Virtual Server* under
    ``server-policy/vserver`` (whose path repeats "server").

    A menu entry named with the GUI's word for a word of the question counts
    too: "rate limit" is *HTTP Access Limit* (``rate`` -> "access limit"),
    not the gRPC page whose dialog happens to carry a "Rate Limit" field
    (measured 2026-11-29 on 7.6.8 and 8.0.8: gRPC and API Gateway ranked
    first, HTTP Access Limit eighth)."""
    q, l = set(terms(query)), set(terms(leaf))
    if not q or not l:
        return 1.0
    if q == l:
        return 2.0
    # the question names the page and says more ("virtual server pool"):
    # a leaf of two words or more, all of them in the question
    best = 1.3 if (q <= l or (len(l) >= 2 and l <= q)) else 1.0
    for w in q:
        for i, alt in enumerate(FORTINET_SYNONYMS.get(w, ())):
            a = set(terms(alt))
            if a and a <= l:
                best = max(best, 1.6 if i == 0 else 1.4)
    return best


#: the page that EDITS the object its menu entry names (its endpoint carries
#: the leaf's words) before a view that only shows it -- FortiADC 8.0.4 has
#: *FortiView > Server Load Balance > Virtual Server* over
#: ``load_balance_content_routing`` and *Server Load Balance > Virtual Server*
#: over ``load_balance_virtual_server`` (measured 2026-11-29 on fortiadc13).
OWN_ENDPOINT_BOOST = 1.25


def rerank(hits: list, query, leaf_of, endpoint_of=None) -> list:
    """``hits`` of :meth:`Corpus.search` re-sorted with :func:`leaf_boost`,
    and, among hits that share one menu leaf, :data:`OWN_ENDPOINT_BOOST` for
    the one whose endpoint names the leaf. Only then: most pages' endpoints
    name their leaf, and boosting them all would just reshuffle the list."""
    from collections import Counter
    leaves = Counter(tuple(sorted(set(terms(leaf_of(p))))) for _s, p, _h in hits)

    def own(p):
        if endpoint_of is None:
            return 1.0
        leaf = set(terms(leaf_of(p)))
        if not leaf or leaves[tuple(sorted(leaf))] < 2:
            return 1.0
        return OWN_ENDPOINT_BOOST if leaf <= set(terms(endpoint_of(p) or "")) else 1.0
    out = [(s * leaf_boost(query, leaf_of(p)) * own(p), p, h) for s, p, h in hits]
    out.sort(key=lambda r: -r[0])
    return out


def _matched_fields(fields: list, hit: set, n: int = 6) -> list:
    out = []
    for f in fields:
        words = set(terms(f.get("label"), keep_stop=True)) | set(terms(f.get("key"), keep_stop=True))
        if words & hit:
            out.append({"label": _clip(f.get("label"), 80), "key": f.get("key"),
                        "help": _clip(f.get("help"), 160)})
            if len(out) >= n:
                break
    return out


def where_in_fortinet(appliance_id: int, query: str, limit: int = DEFAULT_HITS) -> dict:
    """Where a setting lives in THIS appliance's Fortinet GUI: the menu path,
    the tab, the dialog fields that matched, and the SATOM page that draws the
    same GUI. From the layouts measured on lab devices, resolved to the
    appliance's exact build."""
    from . import gui_pages, gui_products
    ap = _appliance(appliance_id)
    _need_any("protection.view")
    limit = _limit(limit)
    if not terms(query, keep_stop=True):
        raise ValueError("query is empty")
    corpus, fw, product = _gui_corpus(ap)
    base = {"appliance": ap.name, "product": gui_products.label(product) or ap.kind,
            "firmware": fw or "unknown"}
    if corpus is None or not corpus.n:
        return {**base, "status": "no_layouts", "results": [],
                "note": "SATOM has no measured GUI layout for this product or build."}
    results = []
    hits = rerank(corpus.search(query, limit=limit * 3), query,
                  lambda d: d["entry"]["path"][-1] if d["entry"]["path"] else "",
                  lambda d: d["entry"].get("endpoint") or d["tpl"].get("endpoint") or "")[:limit]
    for score, doc, hit in hits:
        e, tpl = doc["entry"], doc["tpl"]
        results.append({
            "menu": " > ".join(e["path"]), "page": e["page"],
            "endpoint": e.get("endpoint") or tpl.get("endpoint") or "",
            "tabs": [v for v in doc["views"] if v["tab"] or v["endpoint"]][:6],
            "page_kind": list(e.get("kinds") or []),
            "matched_fields": _matched_fields(doc["fields"], hit),
            "satom_url": _satom_page_url(ap, e),
            "layout": (gui_pages.origin_of(ap, tpl, gui_products.label(product)) or {}).get("text"),
            "score": round(score, 2)})
    if not results:
        return {**base, **_no_match(note="No page of this build's GUI matches; try the "
                                         "words the Fortinet GUI uses, or api_lookup.")}
    return {**base, "status": "ok", "source": "measured_gui_layout", "results": results}


# ---------------------------------------------------------------------------
# the API library of one appliance's build
# ---------------------------------------------------------------------------

def _build(appliance) -> dict:
    from . import api_library
    return api_library.resolve_appliance(appliance)


def _channels(product: str, version: str) -> dict:
    from . import api_library
    return _cached(("channels", product, version),
                   lambda: api_library.channels_at(product, version).get("endpoints") or {})


def lib_path(product: str, endpoint: str, known=()) -> str:
    """The API-library key of a GUI template endpoint: ``cmdb/server-policy/
    policy`` -> ``server-policy/policy``; the crawl's dotted child
    (``waf/url-access.url-access-rule``) -> the library's slash form when the
    build has it."""
    from .gui_products import lib_key
    from .not_in_gui import endpoint_key
    k = endpoint_key(lib_key(product, endpoint or "")).strip("/")
    if k in known:
        return k
    slash = k.replace(".", "/")
    return slash if slash in known else k


def _gui_menu_by_endpoint(appliance, known=()) -> dict:
    """``{library endpoint: "Menu > Page"}`` of the appliance's GUI layouts."""
    return _gui_endpoints(appliance, known)[0]


def _gui_endpoints(appliance, known=()) -> tuple:
    """``({library endpoint: "Menu > Page"}, {endpoints a page is built on})``
    -- the second set tells a page's own object from its tabs."""
    corpus, _fw, product = _gui_corpus(appliance)
    out: dict = {}
    primary: set = set()
    if corpus is None:
        return out, primary
    for doc in corpus.payloads:
        menu = " > ".join(doc["entry"]["path"])
        own = doc["entry"].get("endpoint")
        if own:
            primary.add(lib_path(product, own, known))
        for ep in [own] + [v["endpoint"] for v in doc["views"]]:
            if ep:
                out.setdefault(lib_path(product, ep, known), menu)
    return out, primary


def _norm_object(text: str) -> str:
    s = str(text or "").strip()
    s = re.sub(r"^(config\s+)", "", s, flags=re.I)
    s = re.sub(r"^/?api/v[\d.]+/(cmdb|monitor)/", "", s)
    return s.strip("/").strip()


def _resolve_object(appliance, product: str, version: str, obj: str):
    """``(path, how, candidates)``: an exact name (REST path, registry name,
    CLI path, GUI page id) first, a search over the build's endpoints and GUI
    labels otherwise."""
    from . import gui_pages
    eps = _channels(product, version)
    want = _norm_object(obj)
    low = want.lower()
    for path, ep in eps.items():
        cli = str((ep.get("attrs") or {}).get("cli_path") or "")
        if low in (path.lower(), cli.lower()) or low in [n.lower() for n in ep.get("rest_names") or []]:
            return path, "exact", []
    corpus, fw, gprod = _gui_corpus(appliance)
    if corpus is not None and gprod and want in gui_pages.page_ids(gprod):
        for doc in corpus.payloads:
            if doc["entry"]["page"] == want:
                path = lib_path(gprod, doc["entry"].get("endpoint"), eps)
                if path in eps:
                    return path, "gui_page", []
    # ranked by the object's own name like api_lookup: "log forwarding" is
    # system/log-forward, not its child table .../log-filter (FortiAnalyzer
    # 7.6.7, measured 2026-11-29); "real server pool" is the FortiADC page
    # *Real Server Pool* (load_balance_pool), not load_balance_real_server
    # only objects of this build compete (a URN alias of the same object
    # outranked it and was then dropped, leaving the child table first)
    found = [h for h in api_corpus(appliance, product, version).search(want, limit=40)
             if h[1].get("path") in eps]
    hits = _rank_objects(found, want)[:5]
    paths = [h[1]["path"] for h in hits]
    if not paths:
        return None, "none", []
    return paths[0], "search", paths[1:]


def _object_names(rec: dict) -> list:
    """The names an object goes by: its GUI page, and the last one and last
    two segments of its path that are not ``{placeholders}``
    (``system/admin/user`` is "user" and "admin user"; FortiAnalyzer's
    ``system/log-forward`` sits under "Not in GUI > system log-forward" and is
    still "log-forward")."""
    menu = (rec.get("menu") or "").split(" > ")[-1]
    segs = [x for x in (rec.get("path") or "").split("/") if x and not x.startswith("{")]
    tail = [segs[-1], " ".join(segs[-2:])] if len(segs) >= 2 else segs[-1:]
    return ([menu] if menu else []) + tail


def _object_leaf(rec: dict) -> str:
    """The first name of :func:`_object_names` (the GUI page, else the path's tail)."""
    names = _object_names(rec)
    return names[0] if names else ""


def _rank_objects(hits: list, query) -> list:
    """Search hits re-sorted by the object's own names (:func:`leaf_boost` over
    :func:`_object_names`), and of objects sharing one GUI page the page's own
    endpoint first (FortiADC *Real Server Pool* edits ``load_balance_pool``;
    ``load_balance_real_server`` is a tab of it)."""
    from collections import Counter
    menus = Counter(r.get("menu") for _s, r, _h in hits if r.get("menu"))
    out = []
    for sc, rec, h in hits:
        b = max([leaf_boost(query, n) for n in _object_names(rec)] or [1.0])
        if rec.get("menu") and menus[rec["menu"]] >= 2 and rec.get("primary"):
            b *= OWN_ENDPOINT_BOOST
        out.append((sc * b, rec, h))
    out.sort(key=lambda r: -r[0])
    return out


def api_corpus(appliance, product: str, version: str) -> Corpus:
    from . import api_library

    def build():
        eps = api_library.endpoints_at(product, version)
        chans = _channels(product, version)
        menus, primary = _gui_endpoints(appliance, chans)
        by_path: dict = {}
        for name, e in eps.items():
            path = api_library.urn_key(e.get("urn") or "") or name
            rec = by_path.setdefault(path, {"path": path, "names": set(), "summary": e})
            rec["names"].add(name)
            if e.get("verdict") == "ok" and rec["summary"].get("verdict") != "ok":
                rec["summary"] = e
        for path in chans:
            by_path.setdefault(path, {"path": path, "names": set(), "summary": {}})
        docs = []
        for path, rec in by_path.items():
            ch = chans.get(path) or {}
            cli = (ch.get("attrs") or {}).get("cli_path") or ""
            menu = menus.get(path, "")
            rec["menu"] = menu
            rec["primary"] = path in primary
            docs.append((rec, [(path.replace("/", " ").replace("-", " "), 3.0),
                               (" ".join(n.replace("_", " ") for n in rec["names"]), 2.0),
                               (cli, 2.0), (menu, 2.5),
                               (rec["summary"].get("section"), 1.0)]))
        return Corpus(docs, synonyms=_synonyms())

    return _cached(("api", product, version, appliance.id), build)


_VERDICT_TEXT = {"ok": "served (measured)", "absent": "not served on this build (measured)",
                 "error": "asked, no answer (not a 'no')"}


def api_lookup(appliance_id: int, query: str, limit: int = DEFAULT_HITS) -> dict:
    """REST endpoints of THIS appliance's build for an object or a task: the
    URN, whether the build serves it (measured), the CLI path, and where the
    GUI shows it."""
    from . import api_library
    ap = _appliance(appliance_id)
    _need_any("registry.view")
    limit = _limit(limit)
    if not terms(query, keep_stop=True):
        raise ValueError("query is empty")
    b = _build(ap)
    base = {"appliance": ap.name, "product": b.get("product"), "version": b.get("version"),
            "build": (b.get("build") or {}).get("build") or "",
            "library_status": b.get("status")}
    if not b.get("version"):
        return {**base, "status": "unknown_firmware", "results": [],
                "note": "The appliance's firmware is unknown; run a firmware check first."}
    if b.get("status") == "unmeasured":
        return {**base, "status": "unmeasured", "results": [], "note": UNMEASURED_NOTE}
    product, version = b["product"], b["version"]
    chans = _channels(product, version)
    attrs = api_library.rest_attrs(product, version)
    want = _norm_object(query)
    corpus = api_corpus(ap, product, version)
    exact = [rec for rec in corpus.payloads
             if want.lower() == rec["path"].lower() or want in rec["names"]]
    hits = [(99.0, rec, set()) for rec in exact] or rerank(
        corpus.search(query, limit=limit * 3), query,
        lambda r: (r.get("menu") or "").split(" > ")[-1])
    results = []
    for score, rec, _hit in hits[:limit]:
        s, ch = rec.get("summary") or {}, chans.get(rec["path"]) or {}
        a = ch.get("attrs") or {}
        methods = next((attrs[n].get("methods") for n in rec["names"]
                        if isinstance(attrs.get(n), dict) and attrs[n].get("methods")), None)
        results.append({
            "object": rec["path"], "urn": s.get("urn") or ch.get("urn") or "",
            "rest": _VERDICT_TEXT.get(s.get("verdict"), "not measured on this build"),
            "channel": CHANNEL_TEXT.get(ch.get("channel"), ch.get("channel") or "not measured"),
            "cli": ("config " + a["cli_path"]) if a.get("cli_path") else "",
            "kind": a.get("kind") or "", "mkey": a.get("mkey") or "",
            "methods": methods, "section": s.get("section") or "",
            "gui_menu": rec.get("menu") or "",
            "measured_on": list(s.get("witnesses") or [])[:5],
            "last_seen": s.get("last_seen") or "", "score": round(score, 2)})
    if not results:
        return {**base, **_no_match(note="No endpoint of this build matches.")}
    return {**base, "status": "ok", "source": "api_library", "results": results}


# ---------------------------------------------------------------------------
# object_schema -- every field of one object on one build
# ---------------------------------------------------------------------------

def _gui_field_map(appliance, product: str, path: str, version: str, fw: str) -> tuple:
    """``(keys_or_None, {key: gui field}, layout info)`` of the GUI page that
    edits ``path``."""
    from . import gui_pages, not_in_gui
    keys, info = not_in_gui.layout_keys(product, path, version, fw)
    info = dict(info or {})
    fmap: dict = {}
    corpus, _fw, _p = _gui_corpus(appliance)
    page = info.get("page")
    if page:
        tpl, _m = gui_pages.template(page, fw, product)
        for f in _gui_fields(tpl or {}):
            fmap.setdefault(f["key"], f)
        for doc in (corpus.payloads if corpus else []):
            if doc["entry"]["page"] == page:
                info["menu"] = " > ".join(doc["entry"]["path"])
                break
    if keys is None:
        # not wired into "Not in GUI": the page whose own endpoint is this object
        for doc in (corpus.payloads if corpus else []):
            if lib_path(product, doc["entry"].get("endpoint"), (path,)) == path:
                info = {"page": doc["entry"]["page"], "menu": " > ".join(doc["entry"]["path"]),
                        "origin": gui_pages.origin_of(appliance, doc["tpl"])}
                for f in doc["fields"]:
                    fmap.setdefault(f["key"], f)
                break
    return keys, fmap, info


def object_schema(appliance_id: int, object: str, field: str = "",  # noqa: A002
                  limit: int = MAX_FIELDS) -> dict:
    """Every field of one object on THIS appliance's build: GUI label and help,
    type, choices, default, range, whether the GUI shows it, and which channel
    writes it (REST, or CLI over SSH). ``field`` narrows to matching fields."""
    from . import api_library, gui_store
    ap = _appliance(appliance_id)
    _need_any("protection.view", "registry.view")
    try:
        limit = max(1, min(int(limit), MAX_FIELDS))
    except (TypeError, ValueError):
        limit = MAX_FIELDS
    if not _norm_object(object):
        raise ValueError("object is empty: pass a REST path, a CLI path or words")
    b = _build(ap)
    base = {"appliance": ap.name, "product": b.get("product"), "version": b.get("version"),
            "build": (b.get("build") or {}).get("build") or "",
            "library_status": b.get("status")}
    if not b.get("version"):
        return {**base, "status": "unknown_firmware", "fields": [],
                "note": "The appliance's firmware is unknown; run a firmware check first."}
    product, version = b["product"], b["version"]
    path, how, others = _resolve_object(ap, product, version, object)
    if path is None:
        if b.get("status") == "unmeasured":
            return {**base, "status": "unmeasured", "fields": [], "note": UNMEASURED_NOTE}
        return {**base, "status": "no_match", "fields": [],
                "note": "No object of this build matches %r; try api_lookup or "
                        "where_in_fortinet first." % _clip(object, 80)}
    ep = _channels(product, version).get(path) or {}
    a = ep.get("attrs") or {}
    rest = api_library.fields_at(product, path, version)
    rest_fields = rest.get("fields") or {}
    fw = gui_store.firmware_of(ap) or version
    gui_keys, fmap, info = _gui_field_map(ap, product, path, version, fw)

    lib = {k: v for k, v in (ep.get("fields") or {}).items() if v.get("channel") != "meta"}
    names = list(fmap) + sorted(k for k in set(lib) | set(rest_fields)
                                if k not in fmap and (lib.get(k) or {}).get("channel") != "meta"
                                and not k.endswith("_val"))
    if lib or rest_fields:
        # a key the build has; a GUI control with no field behind it is dropped
        names = [n for n in names if n in lib or n in rest_fields]
    if field:
        fq = set(terms(field, keep_stop=True))
        names = [n for n in names
                 if fq & (set(terms(n, keep_stop=True))
                          | set(terms((fmap.get(n) or {}).get("label"), keep_stop=True)))]
    out = []
    for n in names[:limit]:
        spec, lspec, g = rest_fields.get(n) or {}, lib.get(n) or {}, fmap.get(n) or {}
        la = lspec.get("attrs") or {}
        opts = spec.get("options") or None
        if not opts and (la.get("cli_type") == "option" or g.get("kind") in ("select", "radio")):
            opts = api_library.field_options_at(product, path, version, n)
        rec = {"key": n, "label": _clip(g.get("label"), 80) or None,
               "type": spec.get("type") or la.get("cli_type") or g.get("kind") or None,
               "options": list(opts)[:30] if opts else None,
               "default": spec.get("default"), "required": spec.get("required") or g.get("required"),
               "range": la.get("range") or ([g["min"], g["max"]] if "min" in g and "max" in g else None),
               "references": la.get("datasource") or None,
               "channel": CHANNEL_TEXT.get(lspec.get("channel"), "not measured on this build"),
               "in_gui": (n in gui_keys) if gui_keys is not None else (bool(g) or None),
               "help": _clip(g.get("help"), 200) or None,
               "shown_when": "depends on another field" if g.get("cond") else None}
        out.append({k: v for k, v in rec.items() if v not in (None, "", [])})
    gui = None
    if info.get("page"):
        origin = info.get("origin") or {}
        entry = {"page": info["page"], "special": None}
        gui = {"page": info["page"], "menu": info.get("menu") or "",
               "satom_url": _satom_page_url(ap, entry),
               "layout": origin.get("text") if isinstance(origin, dict) else None}
    notes = ["Fields are this build's (%s %s). A field that is not listed does not exist "
             "on this build or was not measured; do not offer one from another build."
             % (product, version)]
    if gui_keys is not None and any(r.get("in_gui") is False for r in out):
        notes.append("in_gui false = the Fortinet GUI does not show it; SATOM shows it in the "
                     "object's 'Not in GUI, but in CLI' section and writes it by the channel given.")
    if rest.get("status") in ("blind", "unmeasured") and not lib:
        notes.append("The API library could not read this object's fields on this build "
                     "(status %s)." % rest.get("status"))
    return {**base, "status": "ok", "source": "api_library + measured_gui_layout",
            "object": path, "resolved": how, "other_candidates": others,
            "urn": ep.get("urn") or "", "cli": ("config " + a["cli_path"]) if a.get("cli_path") else "",
            "kind": a.get("kind") or "", "mkey": a.get("mkey") or "",
            "rest_status": rest.get("status"), "gui": gui,
            "field_count": len(names), "fields": out,
            "truncated": max(0, len(names) - len(out)), "note": " ".join(notes)}


__all__ = ["docs_search", "find_in_satom", "where_in_fortinet", "api_lookup",
           "object_schema", "prefetch", "is_howto", "Corpus", "terms", "stem", "leaf_boost",
           "rerank", "clear_cache"]
