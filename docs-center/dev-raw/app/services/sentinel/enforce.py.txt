"""IP blocking: one decision, sent to the FortiGates, to Cloudflare, or to both.

``block`` is the only way in (the page, an incident, the API). It writes the
entry and its ``queued`` pushes and touches no device. ``tick`` runs inside the
response runner, once a minute on the primary, and is the only code that writes:

* **FortiGate** — FortiOS quarantine of the source address, with its expiry.
* **Cloudflare** — SATOM's own custom WAF rule in the zone (cloudflare_client).

Both places lift the block on their own at its expiry, so a SATOM that is down
never leaves a permanent block behind.

What every block must satisfy, in this order: the attacked address is a VIP
SATOM knows; each chosen place can enforce for that VIP; the response engine is
armed and not delegated; the source is not Cloudflare's own; and, while border
corroboration is required, each place has itself seen the source. Only the last
one can be overridden, in writing. ``blocklist.add`` then applies the address
policy (public host, never-block list, capacity, mandatory expiry).

Disarming the engine stops new blocks. It never stops a release or an expiry.
"""
from __future__ import annotations

import ipaddress
import logging
from datetime import datetime, timedelta

from ...clients import client_for
from ...models import Appliance, db
from ...models_sentinel import SentinelBlockEntry, SentinelBlockPush as Push
from .. import audit, change_freeze, cloudflare_client as cloudflare
from . import blocklist, config, edge as edge_mod, vips

logger = logging.getLogger(__name__)

FORTIGATE = "fortigate"
CLOUDFLARE = "cloudflare"
BOTH = "both"
PLACES = {FORTIGATE: "FortiGate", CLOUDFLARE: "Cloudflare",
          BOTH: "FortiGate and Cloudflare"}

#: An applied block is read again this often: a FortiGate that rebooted or
#: failed over may have lost its quarantine list.
RECHECK = timedelta(minutes=15)
#: Clock difference tolerated between SATOM and a FortiGate.
SKEW = 120


# --------------------------------------------------------------------------- #
#  Where                                                                        #
# --------------------------------------------------------------------------- #
def fortigates() -> list:
    """The FortiGates an administrator chose to enforce blocks."""
    ids = {int(i) for i in str(config.get("block_fortigates") or "").split(",")
           if i.strip().isdigit()}
    return [a for a in Appliance.query.order_by(Appliance.name).all()
            if a.id in ids and a.kind == "fortigate"]


def not_armed() -> str:
    """Why this SATOM may not write a new block now, or ``""``."""
    dlg = config.delegation()
    if dlg["delegated"]:
        return (f"response is delegated to {dlg['to'] or 'a peer responder'}: "
                "this SATOM blocks nothing")
    if not config.get("response_enabled"):
        return ("the response engine is off. Turn on 'Response engine armed' in "
                "Settings > AI > Sentinel")
    return ""


def targets(vip: dict, place: str) -> tuple[list[dict], str]:
    """``([{kind, target, label}], refusal)`` for one VIP and one place."""
    out = []
    if place in (FORTIGATE, BOTH):
        chosen = fortigates()
        # The FortiGate that holds the VIP is the one its traffic crosses.
        holders = [a for a in chosen if a.id in vip["fortigates"]] or chosen
        if not holders and not config.get("feed_enabled"):
            return [], ("no FortiGate is chosen to enforce blocks. Choose one in "
                        "Settings > AI > Sentinel, or publish the blocklist feed")
        out += [{"kind": FORTIGATE, "target": str(a.id), "label": a.name}
                for a in holders]
    if place in (CLOUDFLARE, BOTH):
        zones = cloudflare.coverage(vip["addresses"])
        if not zones:
            return [], (f"no enabled Cloudflare zone has a proxied name that leads "
                        f"to {vip['address']}, so Cloudflare never sees this "
                        "traffic. Map the name to the VIP in Settings > "
                        "Integrations > Cloudflare")
        out += [{"kind": CLOUDFLARE, "target": z["id"], "label": z["name"],
                 "zone": z} for z in zones]
    return out, ""


def vip_choices(visible: set | None = None) -> list[dict]:
    """Every VIP with the places that can enforce for it (page and API)."""
    return [dict(v, places=[p for p in (FORTIGATE, CLOUDFLARE)
                            if not targets(v, p)[1]])
            for v in vips.inventory(visible)]


def state() -> dict:
    """What is configured, for the page and the API. No device is contacted."""
    cf = cloudflare.config()
    return {"default_place": config.get("block_place"), "not_armed": not_armed(),
            "fortigates": [{"id": a.id, "name": a.name} for a in fortigates()],
            "feed_enabled": bool(config.get("feed_enabled")),
            "cloudflare": {"ready": cf["ready"], "enabled": cf["enabled"],
                           "zones": [z["name"] for z in cf["zones"] if z["enabled"]]}}


# --------------------------------------------------------------------------- #
#  Block (web tier: database only)                                              #
# --------------------------------------------------------------------------- #
def _refused(reason: str, overridable: bool = False) -> dict:
    return {"ok": False, "status": blocklist.REFUSED, "reason": reason,
            "entry": None, "overridable": overridable}


def _evidence(ip: str, vip: dict, tgts: list, place: str, stored: dict | None) -> list:
    """``[(who, border result)]``, one per place that must have seen *ip*."""
    if not config.get("edge_require"):
        return []
    out = []
    if place in (FORTIGATE, BOTH):
        out.append(("FortiGate", stored if stored is not None
                    else edge_mod.probe(vip["appliance_id"], ip, 24)))
    out += [(f"Cloudflare {t['label']}", cloudflare.seen(t["zone"], ip))
            for t in tgts if t["kind"] == CLOUDFLARE]
    return out


def block(ip: str, *, vip: str, place: str = "", hours: int = 0, reason: str = "",
          actor: str = "", source: str = "manual", incident_id: int = 0,
          stored_edge: dict | None = None, override: bool = False,
          override_reason: str = "", visible: set | None = None) -> dict:
    """Block *ip* for traffic to *vip* at *place*, or say exactly why not.

    *stored_edge* is the border verdict already on an incident: the block then
    rests on the answer that scored it, not on a second lookup."""
    place = place or config.get("block_place")
    if place not in PLACES:
        return _refused(f"'{place}' is not a place: use {', '.join(PLACES)}")
    addr = blocklist.parse(ip)
    why = blocklist.not_listable(addr)
    if why:
        return _refused(why)
    ip = str(addr)
    target_vip = vips.find(vip, visible)
    if target_vip is None:
        return _refused(f"'{vip}' is not a VIP SATOM knows. An address is blocked only "
                        "for traffic to a VIP; run a configuration sync if the VIP is new"
                        if vip else "choose the VIP under attack: an address is blocked "
                                    "only for traffic to a VIP")
    tgts, why = targets(target_vip, place)
    if why:
        return _refused(why)
    if tgts and not_armed():
        return _refused(not_armed())
    if cloudflare.own_address(ip):
        return _refused("this is one of Cloudflare's own addresses: blocking it cuts "
                        "every visitor who arrives through Cloudflare")

    evidence = _evidence(ip, target_vip, tgts, place, stored_edge)
    # All of them must agree; the first that does not is the one recorded.
    who, verdict = next(((w, e) for w, e in evidence if not edge_mod.blockable(e)[0]),
                        evidence[0] if evidence else ("", {}))
    out = blocklist.add(ip, hours=hours, reason=reason, actor=actor,
                        incident_id=incident_id, source=source,
                        appliance_id=target_vip["appliance_id"], edge=verdict,
                        override=override, override_reason=override_reason,
                        place=place, vip=target_vip["address"],
                        vip_label=target_vip["label"])
    if not out["ok"]:
        if out.get("overridable") and who:
            out["reason"] = f"{who}: {out['reason']}"
        return out
    entry = out["entry"]
    have = {(p.kind, p.target): p for p in entry.pushes}
    for t in tgts:
        push = have.get((t["kind"], t["target"]))
        if push is None:
            push = Push(kind=t["kind"], target=t["target"], label=t["label"][:200])
            entry.pushes.append(push)
        push.status, push.detail = Push.QUEUED, "waiting for the response runner"
    db.session.commit()
    if tgts:
        out["reason"] = "sent to " + ", ".join(t["label"] for t in tgts) + \
                        "; it is in force within a minute"
    return out


def retry(entry: SentinelBlockEntry) -> int:
    """Queue again what failed. A person's decision: nothing retries a failed
    block on its own."""
    failed = [p for p in entry.pushes if p.status == Push.FAILED and entry.live]
    for push in failed:
        push.status, push.detail = Push.QUEUED, "waiting for the response runner"
    db.session.commit()
    return len(failed)


# --------------------------------------------------------------------------- #
#  The runner                                                                   #
# --------------------------------------------------------------------------- #
def _set(push: Push, status: str, detail: str, now: datetime) -> None:
    changed = status != push.status
    push.status, push.detail, push.checked_at = status, detail[:600], now
    if status == Push.APPLIED:
        push.applied_at = push.applied_at or now
    if status == Push.REMOVED:
        push.removed_at = now
    if changed:
        audit.log_action(f"sentinel.block.{status}", target=push.label,
                         detail=f"{push.entry.ip} at {push.kind} {push.label}: {detail}"[:600])


def _work(pushes: list, armed: bool, now: datetime) -> tuple[list, list]:
    """``(to remove, to apply or re-check)`` out of one target's open pushes."""
    drop = [p for p in pushes if not p.entry.live]
    want = [p for p in pushes if armed and p.entry.live and (
        p.status == Push.QUEUED or (p.status == Push.APPLIED and now - (p.checked_at or now) >= RECHECK))]
    return drop, want


def _not_removed(push: Push, error: str, now: datetime) -> None:
    """A removal that failed is tried again every minute, until the block's own
    expiry: from then on neither place enforces it any more."""
    if push.entry.expires_at + timedelta(hours=1) <= now:
        _set(push, Push.REMOVED, "expired on its own there; SATOM could not "
                                 f"confirm it ({error})", now)
    else:
        push.detail, push.checked_at = f"not lifted yet: {error}"[:600], now


def _fortigate(target: str, pushes: list, armed: bool, now: datetime) -> None:
    drop, want = _work(pushes, armed, now)
    if not drop and not want:
        return
    ap = Appliance.query.get(int(target))
    if ap is None:
        error, listed = "this FortiGate is no longer in the inventory", None
    else:
        client = client_for(ap)
        listed, error = client.banned()
    if error:
        for p in drop:
            _not_removed(p, error, now)
        for p in want:
            _set(p, Push.FAILED, error, now)
        return

    def key(ip):
        return ipaddress.ip_address(ip)

    listed = {key(ip): exp for ip, exp in listed.items() if ip}
    errors = {}
    # Released and blocked again before this run: the ban stays, and the new
    # entry inherits whose it is.
    heirs = {key(p.entry.ip): p for p in pushes
             if p in want or (p.entry.live and p.status == Push.APPLIED)}
    for p in drop:
        heir = heirs.get(key(p.entry.ip))
        if heir is not None:
            heir.applied_at, heir.preexisting = heir.applied_at or p.applied_at, p.preexisting
        elif key(p.entry.ip) in listed and not p.preexisting and p.applied_at:
            with change_freeze.passing("a block ends on its own"):
                errors[p.id] = client.unban_ip(p.entry.ip)
    for p in want:
        until = _epoch(p.entry.expires_at)
        present = key(p.entry.ip) in listed
        theirs = listed.get(key(p.entry.ip))          # None = permanent
        p.preexisting = present and (p.preexisting or not p.applied_at) and (
            theirs is None or theirs >= until - SKEW)
        if p.preexisting or (present and theirs and theirs >= until - SKEW):
            continue
        p.applied_at = p.applied_at or now      # from here on it may be ours to lift
        errors[p.id] = client.ban_ip(p.entry.ip, int((p.entry.expires_at - now).total_seconds()))

    after, error = client.banned()
    after = {key(ip) for ip in after or {} if ip}
    for p in drop:
        gone = error is None and key(p.entry.ip) not in after
        if key(p.entry.ip) in heirs:
            _set(p, Push.REMOVED, "a newer block of the same address took over", now)
        elif gone or p.preexisting or not p.applied_at:
            _set(p, Push.REMOVED, "left in place: it was banned there before SATOM"
                 if p.preexisting else "read back: no longer quarantined", now)
        else:
            _not_removed(p, errors.get(p.id) or error or "still quarantined", now)
    for p in want:
        if error is None and key(p.entry.ip) in after:
            _set(p, Push.APPLIED, "already banned there for longer; left as it was"
                 if p.preexisting else "read back: quarantined, the FortiGate lifts "
                                       "it at the expiry", now)
        else:
            _set(p, Push.FAILED, errors.get(p.id) or error
                 or "the FortiGate accepted it but does not list it", now)


def _epoch(dt: datetime) -> int:
    return int((dt - datetime(1970, 1, 1)).total_seconds())


def _cloudflare(target: str, pushes: list, armed: bool, now: datetime) -> None:
    drop, want = _work(pushes, armed, now)
    if not drop and not want:
        return
    keep = [p for p in pushes if p.entry.live and (p.status == Push.APPLIED or p in want)]
    try:
        left_out = cloudflare.sync(target, [(p.entry.ip, p.entry.expires_at) for p in keep])
    except cloudflare.CloudflareError as exc:
        for p in drop:
            _not_removed(p, str(exc), now)
        for p in want:
            _set(p, Push.FAILED, str(exc), now)
        return
    for p in drop:
        _set(p, Push.REMOVED, "read back: no longer in the rule", now)
    for p in keep:
        if p.entry.ip in left_out:
            _set(p, Push.FAILED, "SATOM's rule in this zone is full (Cloudflare allows "
                                 "4,096 characters); release an address first", now)
        else:
            _set(p, Push.APPLIED, "read back: in SATOM's rule, which stops matching "
                                  "it at the expiry", now)


def tick(armed: bool) -> list:
    """Remove what is over, apply what is queued, re-check the rest. One target
    that fails never holds back another."""
    now = datetime.utcnow()
    groups: dict = {}
    for p in Push.query.filter(Push.status != Push.REMOVED).order_by(Push.id).all():
        groups.setdefault((p.kind, p.target), []).append(p)
    out = []
    for (kind, target), pushes in groups.items():
        before = [(p.id, p.status) for p in pushes]
        try:
            (_fortigate if kind == FORTIGATE else _cloudflare)(target, pushes, armed, now)
            db.session.commit()
        except Exception as exc:  # noqa: BLE001 — the other targets still run
            db.session.rollback()
            logger.exception("ip blocking: %s %s", kind, target)
            out.append((kind, target, f"error: {type(exc).__name__}"))
            continue
        out += [(p.entry.ip, p.label, p.status) for p, (_i, was)
                in zip(pushes, before) if p.status != was]
    return out
