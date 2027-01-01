"""Baselines / Combos — scoped containers binding APPROVED templates to a
zone/line/department permutation (the "armado").

A *combo* is one Baseline row per zone x line x department permutation,
auto-generated from the classification catalogs. Operators open a combo and
assign approved templates (the "things") to it; a template may be assigned to
several combos. Provisioning resolves a combo's scope to the matching
appliances and pushes its templates through the shared dry-run -> canary
machinery. Templates stay scope-free; the scope lives on the combo.
"""
from __future__ import annotations

from ..models import Appliance, Baseline, BaselineTemplate, Template, db
from . import section_taxonomy as tax
from . import settings_store


def list_baselines() -> list[Baseline]:
    from .product_scope import scope_query
    return (scope_query(Baseline.query, Baseline.product)
            .order_by(Baseline.name).all())


def get_baseline(baseline_id: int) -> Baseline | None:
    """One baseline, ``None`` when :func:`list_baselines` would not show it
    in this session (ADOM + profile). Workers see every baseline."""
    from .product_scope import scope_query
    return (scope_query(Baseline.query, Baseline.product)
            .filter(Baseline.id == baseline_id).first())


def approved_templates() -> list[Template]:
    """Every APPROVED template, newest version first within a name."""
    from .product_scope import scope_query
    return (scope_query(Template.query, Template.product)
            .filter_by(status=Template.STATUS_APPROVED)
            .order_by(Template.kind, Template.name, Template.version.desc())
            .all())


def approved_templates_for_scope(zone: str = "", line: str = "",
                                  department: str = "",
                                  product: str = "fortiweb") -> list[Template]:
    """APPROVED system-profile templates of ``product`` whose _scope matches
    the given facets.

    An empty facet on the *template* means it applies to any value for that
    facet. An empty facet on the *query* means "any" — so all templates match.
    Returns newest-version-first within each name.
    """
    candidates = (Template.query
                  .filter_by(status=Template.STATUS_APPROVED,
                             kind="system-profile", product=product or "fortiweb")
                  .order_by(Template.name, Template.version.desc())
                  .all())
    out = []
    for t in candidates:
        body = t.body_dict or {}
        scope = body.get("_scope") or {}
        tz = (scope.get("zone") or "").strip()
        tl = (scope.get("line") or "").strip()
        td = (scope.get("department") or "").strip()
        # A template facet == "" means "any"; a query facet == "" means "any".
        if zone and tz and tz != zone:
            continue
        if line and tl and tl != line:
            continue
        if department and td and td != department:
            continue
        out.append(t)
    return out


def _check_product(baseline_product: str, t: Template) -> None:
    if (t.product or "fortiweb") != (baseline_product or "fortiweb"):
        raise ValueError(f'Template "{t.name}" is a {t.product} template; this baseline '
                         f'is for {baseline_product or "fortiweb"}')


def _link_rows(template_ids: list[int], product: str) -> list[BaselineTemplate]:
    """Build junction rows for the given approved template ids, in order.

    Raises ``ValueError`` if any id is missing, not approved or of another
    product."""
    rows: list[BaselineTemplate] = []
    for pos, tid in enumerate(template_ids):
        t = db.session.get(Template, tid)
        if t is None:
            raise ValueError(f"Template {tid} not found")
        if t.status != Template.STATUS_APPROVED:
            raise ValueError(f'Template "{t.name}" is not approved')
        _check_product(product, t)
        rows.append(BaselineTemplate(template_id=t.id,
                                     section=tax.section_for_kind(t.kind),
                                     position=pos))
    return rows


def create_baseline(name: str, *, zone: str = "", line: str = "",
                    department: str = "", template_ids: list[int] | None = None,
                    note: str = "", author: str = "",
                    product: str = "") -> Baseline:
    """``product`` defaults to the ADOM of the session."""
    from .template_compat import session_product
    product = product or session_product()
    name = (name or "").strip()
    if not name:
        raise ValueError("Baseline name is required")
    if Baseline.query.filter_by(name=name).first() is not None:
        raise ValueError(f'A baseline named "{name}" already exists')
    b = Baseline(name=name, zone=(zone or "").strip(), line=(line or "").strip(),
                 department=(department or "").strip(),
                 note=(note or "").strip(), author=(author or "").strip(), product=product)
    b.items = _link_rows(list(template_ids or []), product)
    db.session.add(b)
    db.session.commit()
    return b


def update_baseline(baseline_id: int, *, name: str | None = None,
                    zone: str | None = None, line: str | None = None,
                    department: str | None = None,
                    template_ids: list[int] | None = None,
                    note: str | None = None) -> Baseline:
    b = db.session.get(Baseline, baseline_id)
    if b is None:
        raise ValueError(f"Baseline {baseline_id} not found")
    if name is not None:
        new_name = name.strip()
        if not new_name:
            raise ValueError("Baseline name is required")
        clash = Baseline.query.filter(Baseline.name == new_name,
                                      Baseline.id != b.id).first()
        if clash is not None:
            raise ValueError(f'A baseline named "{new_name}" already exists')
        b.name = new_name
    if zone is not None:
        b.zone = zone.strip()
    if line is not None:
        b.line = line.strip()
    if department is not None:
        b.department = department.strip()
    if note is not None:
        b.note = note.strip()
    if template_ids is not None:
        b.items = _link_rows(list(template_ids), b.product)
    db.session.commit()
    return b


def delete_baseline(baseline_id: int) -> bool:
    b = db.session.get(Baseline, baseline_id)
    if b is None:
        return False
    db.session.delete(b)
    db.session.commit()
    return True


# --------------------------------------------------------------------------- #
#  Combo grid — auto-generated zone x line x department permutations            #
# --------------------------------------------------------------------------- #
def combo_name(zone: str, line: str, department: str, product: str = "fortiweb") -> str:
    """Stable display/identity name for a combo permutation. Names are unique
    across products, so the ones that are not FortiWeb's say whose they are."""
    from .gui_products import label
    name = " / ".join((p or "Any") for p in (zone, line, department))
    return name if (product or "fortiweb") == "fortiweb" else "%s (%s)" % (name, label(product))


def _catalog_axes() -> tuple[list[str], list[str], list[str]]:
    """The three classification axes, each falling back to a single '' ("any")
    slot when its catalog is empty so combos still generate across the others."""
    cls = settings_store.all_classification()
    zones = list(cls.get("zones") or []) or [""]
    lines = list(cls.get("lines") or []) or [""]
    departments = list(cls.get("departments") or []) or [""]
    return zones, lines, departments


def _all_permutations() -> list[tuple[str, str, str]]:
    """Every (zone, line, department) permutation worth a combo. The all-"any"
    triple is skipped (nothing to scope)."""
    zones, lines, departments = _catalog_axes()
    perms = []
    for z in zones:
        for l in lines:
            for d in departments:
                if not (z or l or d):
                    continue
                perms.append((z, l, d))
    return perms


def _existing_triples() -> set[tuple[str, str, str]]:
    """Of the session's product: each one has its own grid."""
    from .template_compat import session_product
    return {((b.zone or ""), (b.line or ""), (b.department or ""))
            for b in Baseline.query.filter_by(product=session_product())}


def missing_combos() -> list[tuple[str, str, str]]:
    """Permutations from the current catalogs that have no Baseline yet."""
    existing = _existing_triples()
    return [p for p in _all_permutations() if p not in existing]


def missing_combo_count() -> int:
    return len(missing_combos())


def generate_missing_combos(author: str = "") -> int:
    """Create a Baseline (combo) for every zone x line x department permutation
    that does not yet have one. Idempotent. Returns the number created."""
    from .template_compat import session_product
    product = session_product()
    existing = _existing_triples()
    created = 0
    for z, l, d in _all_permutations():
        if (z, l, d) in existing:
            continue
        name = combo_name(z, l, d, product)
        # Guard the name unique-constraint even if a manual baseline took it.
        if Baseline.query.filter_by(name=name).first() is not None:
            continue
        db.session.add(Baseline(name=name, zone=z, line=l, department=d, product=product,
                                author=(author or "").strip()))
        existing.add((z, l, d))
        created += 1
    if created:
        db.session.commit()
    return created


def combos_for_template(template_id: int) -> list[Baseline]:
    """The combos a template is currently assigned to (for the catalog chips)."""
    return (Baseline.query
            .join(BaselineTemplate, BaselineTemplate.baseline_id == Baseline.id)
            .filter(BaselineTemplate.template_id == template_id)
            .order_by(Baseline.name)
            .all())


def assigned_templates(baseline: Baseline) -> list[Template]:
    """Resolve a combo's links to Template rows, in assignment order."""
    out = []
    for link in baseline.items:
        t = db.session.get(Template, link.template_id)
        if t is not None:
            out.append(t)
    return out


def available_templates_for_combo(baseline: Baseline) -> list[Template]:
    """Approved, scope-compatible templates NOT yet assigned to this combo.

    Only the NEWEST version of each template is offered (the scope query already
    returns newest-first within a name), so the picker never lists stale revisions.
    """
    assigned_ids = {link.template_id for link in baseline.items}
    # Keep only the newest version of each template FIRST, then drop the ones
    # already assigned to this combo. Doing it the other way round would let an
    # OLD version survive as a candidate when its newest version is assigned.
    latest = _latest_version_only(approved_templates_for_scope(
        baseline.zone or "", baseline.line or "", baseline.department or "",
        baseline.product or "fortiweb"))
    return [t for t in latest if t.id not in assigned_ids]


def _latest_version_only(templates: list[Template]) -> list[Template]:
    """Keep only the newest version of each (kind, name). Assumes the input is
    already ordered newest-version-first within a name."""
    seen: set[tuple[str, str]] = set()
    out: list[Template] = []
    for t in templates:
        key = (t.kind or "", t.name or "")
        if key in seen:
            continue
        seen.add(key)
        out.append(t)
    return out


def group_by_section(templates: list[Template]) -> list[tuple[str, str, list[Template]]]:
    """Group an arbitrary list of templates by their logical SECTION (System /
    Server Objects / Web Protection / Server Policy / config sections...), in the
    same taxonomy order used everywhere else. Empty groups are omitted; input
    order is preserved within each group."""
    from collections import OrderedDict
    groups = OrderedDict()
    for sec in tax.known_sections():
        groups.setdefault(sec["key"], [])
    for t in templates:
        groups.setdefault(tax.section_for_kind(t.kind), []).append(t)
    return [(key, tax.section_label(key), items)
            for key, items in groups.items() if items]


def combo_assign(baseline_id: int, template_id: int) -> Baseline:
    """Assign one approved template to a combo (idempotent)."""
    b = db.session.get(Baseline, baseline_id)
    if b is None:
        raise ValueError(f"Combo {baseline_id} not found")
    t = db.session.get(Template, template_id)
    if t is None:
        raise ValueError(f"Template {template_id} not found")
    if t.status != Template.STATUS_APPROVED:
        raise ValueError(f'Template "{t.name}" is not approved')
    if any(link.template_id == template_id for link in b.items):
        return b  # already assigned
    _check_product(b.product, t)
    b.items.append(BaselineTemplate(template_id=t.id,
                                    section=tax.section_for_kind(t.kind),
                                    position=len(b.items)))
    db.session.commit()
    return b


def assign_on_approval(template: Template) -> Baseline | None:
    """Put an approved profile captured from a device (``_assign``) in the combo
    of its own zone / line / department, created when missing, in place of the
    older versions of the same profile there. None when it names no scope."""
    body = template.body_dict
    scope = body.get("_scope") or {}
    facets = {f: (scope.get(f) or "").strip() for f in FACETS}
    if not body.get("_assign") or not any(facets.values()):
        return None
    b = next((x for x in Baseline.query.order_by(Baseline.id).all()
              if (x.product or "fortiweb") == (template.product or "fortiweb")
              and all((getattr(x, f) or "") == v for f, v in facets.items())), None)
    if b is None:
        name = combo_name(*facets.values(), template.product)
        if Baseline.query.filter_by(name=name).first() is not None:
            name = "%s (%s)" % (name, template.name)
        b = create_baseline(name, author=template.author or "",
                            product=template.product or "fortiweb", **facets)
    family = {t.id: t.version for t in Template.query.filter_by(
        kind=template.kind, name=template.name, product=template.product)}
    if any(family.get(l.template_id, 0) > template.version for l in b.items):
        return b                # a newer version is already there
    for link in [l for l in b.items if l.template_id in family and l.template_id != template.id]:
        b.items.remove(link)
    return combo_assign(b.id, template.id)


def combo_unassign(baseline_id: int, template_id: int) -> Baseline:
    """Remove a template from a combo (the junction row is deleted)."""
    b = db.session.get(Baseline, baseline_id)
    if b is None:
        raise ValueError(f"Combo {baseline_id} not found")
    link = next((l for l in b.items if l.template_id == template_id), None)
    if link is not None:
        b.items.remove(link)
        db.session.commit()
    return b


def matching_devices(baseline: Baseline, query=None) -> list[Appliance]:
    """Appliances whose classification matches the baseline scope. An empty
    facet on the baseline means "any" for that facet.

    ``query`` narrows the candidates first; the web views pass
    ``visible_appliances()`` so a baseline never reaches a device the user
    cannot see (another ADOM, maintenance)."""
    q = Appliance.query if query is None else query
    # One product per baseline: from the Global ADOM a FortiWeb combo with
    # the same zone as a FortiADC would otherwise push FortiWeb writes to it.
    q = q.filter(Appliance.kind == (getattr(baseline, "product", "") or "fortiweb"))
    if (baseline.zone or "").strip():
        q = q.filter(Appliance.zone == baseline.zone)
    if (baseline.line or "").strip():
        q = q.filter(Appliance.line == baseline.line)
    if (baseline.department or "").strip():
        q = q.filter(Appliance.department == baseline.department)
    return q.order_by(Appliance.name).all()


def template_push_parts(templates) -> list:
    """``[(template, push items)]`` for the given templates, in order: each
    template's ``{{ variables }}`` render from ITS bindings
    (``template_bindings.render_parts_for_devices``)."""
    from .bulk import iter_push_items
    from . import provisioning as prov
    parts: list = []
    for t in templates:
        if t.kind == Template.KIND_SYSTEM:
            # A system profile body is {"items": [...]}: build its writes the
            # way System Provisioning does, or the combo pushes nothing.
            parts.append((t, prov.push_items(prov.SystemProfile.from_template(t))))
        else:
            parts.append((t, iter_push_items(t.body_dict)))
    return parts


def baseline_push_parts(baseline: Baseline) -> list:
    """``[(template, push items)]`` of every composing template, in baseline
    order (section by section)."""
    return template_push_parts(assigned_templates(baseline))


# --------------------------------------------------------------------------- #
#  Device -> its baseline (every combo its classification falls into)          #
# --------------------------------------------------------------------------- #
FACETS = ("zone", "line", "department")


def same_product(baseline: Baseline, appliance: Appliance) -> bool:
    """A baseline composes templates of ONE product; a FortiWeb combo never
    reaches a FortiADC. Rows predating the column read as FortiWeb."""
    return ((baseline.product or "fortiweb").lower()
            == (appliance.kind or "fortiweb").lower())


def baseline_covers(baseline: Baseline, appliance: Appliance) -> bool:
    """True when the device's classification falls inside the baseline scope:
    every facet the baseline sets must equal the device's ("" = any)."""
    for f in FACETS:
        want = (getattr(baseline, f, "") or "").strip()
        if want and want != (getattr(appliance, f, "") or "").strip():
            return False
    return True


def _specificity(baseline: Baseline) -> int:
    return sum(1 for f in FACETS if (getattr(baseline, f, "") or "").strip())


def device_baselines(appliance: Appliance) -> list[Baseline]:
    """Every baseline the device's classification falls into, least specific
    first (``Any / Any / Dept`` before ``DMZ / Web / Dept``), so the most
    specific combo is applied last and wins where two set the same thing."""
    rows = [b for b in list_baselines()
            if same_product(b, appliance) and baseline_covers(b, appliance)]
    return sorted(rows, key=lambda b: (_specificity(b), b.name or ""))


def device_templates(appliance: Appliance, baseline_id: int | None = None) -> dict:
    """The full baseline of ONE device, resolved from what is configured.

    Default: the union of every combo the device's zone / line / department
    falls into (:func:`device_baselines`). ``baseline_id`` narrows it to one
    baseline the operator picked — it may sit outside the device's
    classification (that is the point of picking it), but never outside its
    product.

    One template per (kind, name): when two combos carry the same template,
    the MORE SPECIFIC combo's version is the one pushed; at equal
    specificity the newer version wins. Templates that are no longer
    approved are left out and named in ``skipped``.

    Returns ``{"baselines", "templates", "source", "skipped", "error"}`` —
    ``source`` maps template id -> the baseline name it came from.
    """
    out = {"baselines": [], "templates": [], "source": {}, "skipped": [],
           "error": ""}
    if baseline_id:
        b = get_baseline(int(baseline_id))
        if b is None:
            out["error"] = f"Baseline #{baseline_id} does not exist in this ADOM."
            return out
        if not same_product(b, appliance):
            out["error"] = (f'Baseline "{b.name}" is a {b.product or "fortiweb"} '
                            f'baseline; {appliance.name} is a {appliance.kind}.')
            return out
        rows = [b]
    else:
        rows = device_baselines(appliance)
    out["baselines"] = rows

    chosen: dict[tuple[str, str], tuple[int, Template, str]] = {}
    for b in rows:
        spec = _specificity(b)
        for t in assigned_templates(b):
            if t.status != Template.STATUS_APPROVED:
                out["skipped"].append(f"{t.name} v{t.version} ({t.status})")
                continue
            key = (t.kind or "", t.name or "")
            prev = chosen.get(key)
            if (prev is None or spec > prev[0]
                    or (spec == prev[0] and (t.version or 0) > (prev[1].version or 0))):
                chosen[key] = (spec, t, b.name)
    out["templates"] = [t for _s, t, _n in chosen.values()]
    out["source"] = {t.id: n for _s, t, n in chosen.values()}
    return out


# --------------------------------------------------------------------------- #
#  Template -> combos (assign one template to many combos at once)              #
# --------------------------------------------------------------------------- #
def template_combo_id_map() -> dict[int, list[int]]:
    """For every template, the ids of the combos it is currently assigned to."""
    out: dict[int, list[int]] = {}
    for link in BaselineTemplate.query.all():
        out.setdefault(link.template_id, []).append(link.baseline_id)
    return out


def set_template_combos(template_id: int, combo_ids) -> dict:
    """Sync a template's combo memberships to EXACTLY ``combo_ids`` (add the
    missing links, drop the deselected ones). Idempotent. The template must be
    approved. Returns {'added', 'removed', 'total'}."""
    t = db.session.get(Template, template_id)
    if t is None:
        raise ValueError(f"Template {template_id} not found")
    if t.status != Template.STATUS_APPROVED:
        raise ValueError(f'Template "{t.name}" is not approved')
    want = {int(c) for c in combo_ids}
    if want:
        valid = {b.id for b in Baseline.query.filter(Baseline.id.in_(want)).all()
                 if (b.product or "fortiweb") == (t.product or "fortiweb")}
        want &= valid
    links = BaselineTemplate.query.filter_by(template_id=template_id).all()
    have = {l.baseline_id for l in links}
    added = removed = 0
    for cid in want - have:
        b = db.session.get(Baseline, cid)
        if b is None:
            continue
        b.items.append(BaselineTemplate(template_id=template_id,
                                        section=tax.section_for_kind(t.kind),
                                        position=len(b.items)))
        added += 1
    for l in links:
        if l.baseline_id not in want:
            db.session.delete(l)
            removed += 1
    if added or removed:
        db.session.commit()
    return {"added": added, "removed": removed, "total": len(want)}


def grouped_approved_templates() -> list[tuple[str, str, list[Template]]]:
    """Approved templates grouped by their logical SECTION (System / Web
    Protection / Server Policy / config sections), in taxonomy order. Each group
    keeps the approved_templates() ordering (newest version first within a name).
    Empty groups are omitted."""
    from collections import OrderedDict
    groups: "OrderedDict[str, list[Template]]" = OrderedDict()
    for sec in tax.known_sections():
        groups.setdefault(sec["key"], [])
    for t in _latest_version_only(approved_templates()):
        groups.setdefault(tax.section_for_kind(t.kind), []).append(t)
    return [(key, tax.section_label(key), items)
            for key, items in groups.items() if items]
