"""The dependency question of a clone to ANOTHER appliance: what the destination
does not have, what it has with other values, and what the operator wants done.

A plan (:mod:`app.services.clone`) already knows every object the source policy
reaches. On its own it copied the missing ones without a word and REUSED a
same-name object whatever it held, so a policy landed on another block page,
another health check or another signature set and the run was green.

:func:`table` turns a plan into questions, :func:`apply` turns the answers back
into the plan. The answers travel with the request as
``{"shown": [key…], "choices": {key: choice}}`` and the apply RE-PLANS: a
dependency that needs an answer and was never shown refuses the run (the rule
``wpp_decide`` set).

Choices, by state of the object at the destination:

``missing``     ``copy`` it, or ``skip`` it: the field that names it is cleared
                and a row that names it is not created.
``different``   ``rename`` = copy the source's under a new name (the objects
                above it that name it are copied too, up to the policy), or
                ``keep`` the destination's. Never an edit of a live object.
                A certificate is told apart by its serial, issuer and dates.
``material``    a certificate or key: ``copy`` it over SSH where SATOM can, or
                ``skip`` it.
``unsupported`` the destination firmware does not serve it: ``skip``.
"""
from __future__ import annotations

from typing import Any, Iterable

from ..registry.dependencies import FIELD_REFS, children_of, trigger_ref
from . import clone, waf_artifacts
from .cert_import import SSH_ONLY_COLLECTIONS
from .config_compare import facts, leaves
from .wpp_decide import StaleDecision, wpp_subtree

#: Without one of these there is no policy to create, so "leave it out" is not
#: an answer. The profile has its own option in the dialog.
_ESSENTIAL = frozenset({
    clone._VSERVER_URN, clone._VIP_URN, *clone.WPP_URNS,
    "cmdb/server-policy/server-pool",
    "cmdb/server-policy/http-content-routing-policy",
    "cmdb/server-policy/service.predefined",
    "cmdb/server-policy/service.custom",
})

ASK = ("missing", "different", "material", "unsupported")


def _source_name(it) -> str:
    return it.renamed_from or it.mkey


def _id(it) -> tuple[str, str]:
    """An object by its SOURCE identity — what the planner's edges speak."""
    return (it.urn, _source_name(it))


def key_of(it) -> str:
    return "%s|%s" % _id(it)


def _objects(items: list, decided_elsewhere: bool) -> list:
    """The objects the question is about: not the policy itself, and not the
    profile subtree when "new, compare and decide" already answers for it."""
    skip: set = set()
    if decided_elsewhere:
        skip = {id(it) for it in wpp_subtree(items)}
    return [it for it in items
            if it.kind == "object" and it.depth > 0 and id(it) not in skip]


def _tables(it, items: list, planner: Any) -> list[tuple]:
    """``(urn, source rows, destination rows)`` of every sub-table of ``it``. The
    map names the tables, not the source's rows: a table filled only on the
    destination is a difference as well."""
    mine: dict[str, list] = {}
    for sub in items:
        if clone._parent_key(sub) == (it.urn, it.mkey):
            mine.setdefault(sub.urn, []).append(sub.payload)
    urns = dict.fromkeys(list(mine) + [
        c.urn for c in children_of(it.urn)
        if c.urn.startswith(it.urn + "/") and not clone.table_is_empty(it.dst_row, c.urn)])
    return [(urn, mine.get(urn, []),
             [clone._copyable(r) for r in
              planner._dst_subrows(urn, planner._lg(urn), it.mkey) or []])
            for urn in urns]


def _compare(it, items: list, planner: Any) -> tuple[list, str]:
    """``(differences, what could not be compared)`` between the source's object
    and the one the destination has under the same name."""
    src, dst = dict(it.payload), clone._copyable(it.dst_row)
    hidden = clone.secret_fields(src)
    blind = "the box never shows %s" % ", ".join(hidden) if hidden else ""
    if it.status == "cert" or waf_artifacts.is_artifact_urn(it.urn):
        ours, theirs = (facts(r, it.urn, it.mkey) for r in (planner.src, planner.dst))
        blind = "" if ours and theirs else "its content cannot be compared"
        if not blind:
            src.update(ours)
            dst.update(theirs)
    return leaves(src, dst, _tables(it, items, planner)), blind


#: More than this is another object, not a drifted one; the page says how many.
_MAX_DIFF = 500


def table(items: list, planner: Any, *, decided_elsewhere: bool = False) -> list[dict]:
    """One row per object the policy depends on, in plan order."""
    users: dict[tuple, list[str]] = {}
    for _pu, parent, _via, urn, name in planner.edges:
        if parent not in users.setdefault((urn, name), []):
            users[(urn, name)].append(parent)
    out = []
    for it in _objects(items, decided_elsewhere):
        choices: list[str] = []
        detail: list[str] = []
        diff: list[dict] = []
        unverified = ""
        if it.status == "create":
            state = "missing"
            choices = ["copy"] + ([] if it.urn in _ESSENTIAL else ["skip"])
            detail = [it.note] if clone.secret_fields(it.payload) else []
        elif it.status == "exists":
            diff, unverified = _compare(it, items, planner)
            state = "different" if diff else "same"
            choices = ["rename", "keep"] if diff else []
        elif it.status == "cert":
            carried = it.urn[5:] in SSH_ONLY_COLLECTIONS
            if planner._dst_object(it):
                diff, unverified = _compare(it, items, planner)
                state = "different" if diff else "same"
                choices = ((["rename"] if carried else []) + ["keep"]) if diff else []
            else:
                state = "material"
                choices = (["copy"] if carried else []) + ["skip"]
                detail = ["the certificate and its private key travel over SSH"
                          if carried else
                          "SATOM cannot carry this file: upload it on the "
                          "destination first, or leave it out"]
        elif it.status in ("no-endpoint", "no-rest"):
            state, choices, detail = "unsupported", ["skip"], [it.note]
        else:
            continue  # empty: the completeness gate speaks for it
        out.append({
            "key": key_of(it), "label": it.label, "name": _source_name(it),
            "collection": it.urn[5:], "state": state, "choices": choices,
            "detail": detail, "diff": diff[:_MAX_DIFF],
            "more": max(0, len(diff) - _MAX_DIFF), "unverified": unverified,
            "used_by": users.get(_id(it), [])[:3],
        })
    return out


#: Rows that still mean something without the object left out: the field goes and
#: the row stays (``None`` = every field of it). Any other row exists only to name
#: that object. A block page was dropped whole because one header was declined.
_OPTIONAL_ON_ROW: dict[str, frozenset | None] = {
    "cmdb/server-policy/server-pool/pserver-list": None,
    "cmdb/server-policy/policy/http-content-routing-list": None,
    "cmdb/system/replacemsg/page-list": None,
    "cmdb/log/syslog-policy/syslog-server-list": None,
    "cmdb/log/fortianalyzer-policy/fortianalyzer-server-list": None,
    "cmdb/system/certificate.sni/members": frozenset({"verify", "inter-group"}),
    "cmdb/system/certificate.ca-group/members": frozenset({"tsl"}),
    "cmdb/waf/http-header-security/http-header-security-list": frozenset({"exception"}),
    "cmdb/waf/api-rules/sub-url-setting": frozenset({"allow-user-group"}),
}


def _row_survives(urn: str, via: str) -> bool:
    optional = _OPTIONAL_ON_ROW.get(urn, frozenset())
    return optional is None or all(
        t in optional or t in FIELD_REFS or trigger_ref(t)
        for t in (t.strip() for t in via.split("/")))


def _clear(items: list, skipped: set, edges: Iterable[tuple]) -> None:
    """Stop naming the objects left out: a field is dropped, and so is a row
    that only exists to name one."""
    vias: dict[tuple, set] = {}
    for pu, parent, via, urn, name in edges:
        if (urn, name) in skipped:
            vias.setdefault((pu, parent), set()).add((via, name))
    gone = set()
    for it in items:
        holder = _id(it) if it.kind == "object" else (
            it.urn.rsplit("/", 1)[0], it.parent_mkey)
        for via, name in vias.get(holder, ()):
            if name not in clone.referenced_names(it.payload, via):
                continue
            if it.kind == "subrow" and not _row_survives(it.urn, via):
                gone.add(id(it))
                continue
            for token in (t.strip() for t in via.split("/")):
                for f in (token, token.replace("-", "_")):
                    val = it.payload.get(f)
                    if val == name:
                        it.payload = {k: v for k, v in it.payload.items() if k != f}
                    elif f in clone._LIST_REF_FIELDS and isinstance(val, str):
                        it.payload = {**it.payload, f: " ".join(
                            n for n in val.split() if n != name)}
            it.note = ((it.note + " · ") if it.note else "") + "without %s" % name
    items[:] = [it for it in items if id(it) not in gone]


def apply(items: list, planner: Any, decisions: dict, *, root_name: str,
          suffix: str,
          decided_elsewhere: bool = False) -> dict:
    """Rewrite the plan to what the operator answered. Raises
    :class:`StaleDecision` when a dependency needs an answer it does not have.

    ``root_name`` is the policy's name ON THE SOURCE. ``decisions["renamed"]``
    is filled with the copies made, and read back: the next policy of a bulk run
    names the same copy instead of making a second one."""
    shown = {str(k) for k in decisions.get("shown") or ()}
    choices = decisions.get("choices") or {}
    renamed = decisions.setdefault("renamed", {})
    rows = {r["key"]: r for r in table(items, planner,
                                       decided_elsewhere=decided_elsewhere)}
    picked: dict[str, str] = {}
    unanswered = []
    for key, r in rows.items():
        if r["state"] not in ASK:
            continue
        choice = choices.get(key, "")
        # The destination may have changed between the question and the answer:
        # "copy it" still means the source's object, whatever name it needs.
        if choice in ("copy", "rename") and choice not in r["choices"]:
            choice = next((c for c in ("copy", "rename") if c in r["choices"]), "")
        if key not in shown or choice not in r["choices"]:
            unanswered.append(r)
        picked[key] = choice
    if unanswered:
        raise StaleDecision(
            "%d dependenc%s of this policy still need%s your answer (%s%s) — run "
            "the checks again" % (
                len(unanswered), "y" if len(unanswered) == 1 else "ies",
                "s" if len(unanswered) == 1 else "",
                ", ".join('%s "%s"' % (r["label"], r["name"]) for r in unanswered[:4]),
                "…" if len(unanswered) > 4 else ""))

    asked = {_id(it): it for it in _objects(items, decided_elsewhere)}
    choice_of = {i: picked.get(key_of(it), "") for i, it in asked.items()}
    skipped = {i for i, c in choice_of.items() if c == "skip"}
    keep = {i for i, c in choice_of.items() if c == "keep"}

    # Re-pointing a reference writes the PARENT. Each existing object above a
    # renamed one is copied too, except where the operator said "keep".
    parents: dict[tuple, set] = {}
    children: dict[tuple, set] = {}
    for pu, parent, _via, urn, name in planner.edges:
        parents.setdefault((urn, name), set()).add((pu, parent))
        children.setdefault((pu, parent), set()).add((urn, name))
    rename = {i for i, c in choice_of.items() if c == "rename"}
    todo = list(rename)
    while todo:
        for p in parents.get(todo.pop(), ()):
            if (p in asked and p not in rename and p not in keep
                    and asked[p].status == "exists"):
                rename.add(p)
                todo.append(p)

    # What is still needed, from the policy down: only an object this run writes
    # pulls its own references in. Below a kept or identical object nothing is
    # needed, and copying it left objects nobody named.
    root = next(it for it in items if it.depth == 0 and it.kind == "object")
    done = {i for i in rename if renamed.get(key_of(asked[i]))
            and planner._exists_at_dst(i[0], renamed[key_of(asked[i])])}
    needed: set = set()
    todo = [(root.urn, root_name)]
    while todo:
        for child in children.get(todo.pop(), ()):
            if child in needed or child in skipped:
                continue
            needed.add(child)
            it = asked.get(child)
            if it is None or it.status == "create" or (child in rename
                                                       and child not in done):
                todo.append(child)

    owner = {(it.urn, it.mkey): _id(it) for it in items if it.kind == "object"}

    def _wanted(it) -> bool:
        i = _id(it) if it.kind == "object" else owner.get(clone._parent_key(it))
        return i is None or i not in asked or i in needed

    items[:] = [it for it in items if _wanted(it)]
    _clear(items, skipped, planner.edges)

    rename &= needed
    writes = {(asked[i].urn, asked[i].mkey) for i in rename}
    for it in items:
        parent = clone._parent_key(it)
        if (it.urn, it.mkey) in writes and it.kind == "object":
            if it.status != "cert":  # carried over SSH, never created over REST
                it.status = "exists" if _id(it) in done else "create"
            it.note = "copied under a new name — the destination's own is not touched"
        elif it.kind == "subrow" and parent in owner and owner[parent] in asked:
            if parent in writes:
                it.status = "exists" if owner[parent] in done else "create"
                it.note = ""
            elif (it.status in ("create", "update", "untouched")
                    and asked[owner[parent]].status == "exists"):
                it.status = "exists"
                it.note = "the destination's own object was kept"
    before = {(asked[i].urn, asked[i].mkey): key_of(asked[i]) for i in rename}
    made = clone.deep_rename(
        items, suffix, writes, exists=planner._exists_at_dst,
        fixed={k: renamed[v] for k, v in before.items() if v in renamed})
    for r in made:
        renamed[before[(r["urn"], r["old"])]] = r["new"]
    return {
        "copied": sum(1 for it in items if it.kind == "object" and it.depth > 0
                      and it.status == "create"),
        "renamed": made,
        "skipped": [rows["%s|%s" % i]["name"] for i in sorted(skipped)],
        "kept": [rows["%s|%s" % i]["name"] for i in sorted(keep)],
        "carry": sorted(k for k, c in picked.items()
                        if (c == "copy" and rows[k]["state"] == "material")
                        or (c == "rename" and "cmdb/" + rows[k]["collection"]
                            in clone._CERT_URNS)),
    }


__all__ = ["ASK", "apply", "key_of", "table", "StaleDecision"]
