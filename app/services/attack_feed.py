"""One door to "what has this appliance's WAF logged lately", for every product.

Sentinel's sweep and Scout's WAF rung both ask that question. Before FortiADC
joined them, both called the FortiWeb reader (:mod:`attack_log`) directly — so
pointing either at a FortiADC sent a FortiWeb GUI login to an ADC and came back
as *"GUI login rejected — check the stored admin credentials"*: a transport
mismatch dressed as a credential fault (measured on fortiadc12/13, 2026-11-26).

This module owns the kind → reader choice and nothing else. Both readers hand
back rows in the FortiWeb field vocabulary (``rel_time``, ``main_type``,
``sub_type``, ``signature_id``, ``policy``, ``src`` …), so no consumer needs a
product branch of its own.

It lives OUTSIDE both products on purpose: :mod:`attack_log` is FortiWeb
business code and may not import ADC code (``tests/test_product_separation``),
and the ADC reader may not import FortiWeb code. A neutral dispatcher is the
shape that keeps both of those true.
"""
from __future__ import annotations

#: Products whose attack log SATOM can read. A product absent from here is
#: refused with a sentence, never answered with an empty list.
SUPPORTED_KINDS = ("fortiweb", "fortiadc")


class AttackFeedUnsupported(RuntimeError):
    """The appliance's product has no attack-log reader in SATOM."""


def supports(appliance) -> bool:
    return str(getattr(appliance, "kind", "") or "") in SUPPORTED_KINDS


def recent(appliance, limit: int = 50) -> list[dict]:
    """Newest WAF attack-log rows of one appliance, newest first.

    Raises when the log cannot be read — including a FortiADC that is not
    writing one. Callers already treat a raise as "could not look", which is
    the honest answer; an empty list is reserved for a log that was read and
    held nothing.
    """
    kind = str(getattr(appliance, "kind", "") or "")
    if kind == "fortiadc":
        from . import adc_attack_log
        return adc_attack_log.recent(appliance, limit=limit)
    if kind == "fortiweb":
        from . import attack_log
        return attack_log.recent(appliance, limit=limit)
    raise AttackFeedUnsupported(
        f"SATOM reads the WAF attack log of {', '.join(SUPPORTED_KINDS)}; "
        f"{kind or 'this appliance'} is not one of them")


__all__ = ["SUPPORTED_KINDS", "AttackFeedUnsupported", "supports", "recent"]
