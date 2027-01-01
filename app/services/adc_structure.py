"""The FortiADC side of API → Structure: how a virtual server is made up.

Drawn from the reference map the clone follows (``adc_config.refs``), so the
page and the copy cannot disagree. An object with a tree of its own is a leaf
that says so anywhere else.
"""
from __future__ import annotations

from . import adc_clone, adc_config
from .structure import StructureNode

#: What gets one tree of its own; the rest is drawn where it is named.
ROOTS = ("load_balance_virtual_server", "load_balance_content_routing", "load_balance_pool",
         "security_waf_profile", "load_balance_auth_policy",
         "system_certificate_local_cert_group", "system_certificate_certificate_verify")


def how(table: str) -> str:
    """What a clone does with an object of this table."""
    kind = adc_clone.FILES.get(table)
    if table in adc_clone.PLACE:
        return "chosen on the destination"
    if table == adc_clone.CERT:
        return "copied; its private key must be given"
    if kind and not kind.route:
        return "copied; a file of its own is uploaded by hand"
    return "copied with its file" if kind else "copied"


def tree(registry: dict | None = None) -> list[StructureNode]:
    """One :class:`StructureNode` per :data:`ROOTS`, every reference followed.
    ``via`` is the CLI field (and the REST one where the spelling differs),
    ``endpoint`` the registry name ("" = the registry does not hold it)."""
    if registry is None:
        from ..registry import loader
        registry = loader.load_adc_registry()
    refs = adc_config.refs()
    rows: dict[str, list[str]] = {}
    for table in refs:
        if "_child_" in table:
            rows.setdefault(table.split("_child_")[0], []).append(table)

    def node(table: str, via: str, above: tuple[str, ...]) -> StructureNode:
        own = table in ROOTS and bool(above)
        out = StructureNode(key=table, label=adc_clone.label(table), urn=f"/api/{table}",
                            via=via, endpoint=table if table in registry else "", builtin=True,
                            section="has a tree of its own" if own else
                            "names itself" if table in above else how(table))
        if own or table in above:
            return out
        for child in rows.get(table, ()):
            out.children.append(StructureNode(
                key=child, label=adc_clone.label(child.split("_child_")[1]) + " (rows)",
                urn=f"/api/{child}", endpoint=child if child in registry else "", builtin=True,
                section="copied with its parent",
                children=named(child, (*above, table))))
        out.children += named(table, (*above, table))
        return out

    def named(table: str, above: tuple[str, ...]) -> list[StructureNode]:
        by_target: dict[str, list[str]] = {}
        for cli, (rest, targets) in refs.get(table, {}).items():
            same = cli.replace("-", "_").lower() == rest.replace("-", "_").lower()
            for t in targets:
                by_target.setdefault(t, []).append(cli if same else f"{cli} ({rest})")
        return [node(t, ", ".join(fields), above) for t, fields in by_target.items()]

    return [node(t, "", ()) for t in ROOTS]
