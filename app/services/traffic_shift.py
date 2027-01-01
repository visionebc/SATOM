"""The traffic of a service moves to new servers step by step (canary, blue-green).

A person marks which servers of ONE pool are new and chooses the steps (5 %,
25 %, 50 %, 100 %). SATOM changes the weights, watches the service, takes the
next step when its time is over, and puts the old weights back by itself when
the new servers get worse than what it measured before the first step.

The guarantees are those of "Monitor only", on its table and with its functions
(:mod:`.monitor_window`, ``kind`` = ``shift``, the steps in ``detail``):

* The weights to go back to are stored BEFORE the device is touched, and so is
  every step before it is written. A SATOM that dies in the middle of a step
  goes back; one that dies between two steps goes on watching, and the time
  nobody watched does not count for the next step.
* A return that fails stays open, is tried again and is reported.
* A weight, a status or a list of servers somebody changed by hand meanwhile
  ends the shift: SATOM writes nothing more.
* :func:`tick` runs in its own thread of the scheduler, and once more in the
  scheduled action ``monitor_return``.

What counts as worse: a new server that does not pass the health check of the
device twice in a row, or requests of SATOM to the service that fail or are much
slower than before (:func:`_verdict`).

The service never stays without a server: more than one server must take part,
old servers get requests again before new ones lose them (:func:`_order`), and
SATOM does not go back to old servers that do not answer while new ones do.

Measured (2026-12-30), 200 requests per step, split exact to the request:

* FortiWeb 8.0.8: weight 1 to 9999 (0 is refused), only ``lb-algo``
  ``weighted-round-robin`` follows it. Any change of a member empties the health
  state of the WHOLE pool until the next check. A member in ``maintain`` gets no
  new request and is not checked.
* FortiADC 8.0.4: weight 1 to 256 (0 is refused), method type ``round-robin``.
  A member in ``maintain`` gets no new request and is still checked.
"""
from __future__ import annotations

import hashlib
import json
import logging
import statistics
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

from ..extensions import db
from ..models import Appliance
from ..models_emergency import MonitorWindow
from . import change_freeze, lock_service
from . import monitor_window as mw
from . import server_maint as sm
from . import service_status as SS

logger = logging.getLogger(__name__)

KIND = "shift"
CHECK_S = 15            # between two looks at a running shift
RETRY_S = 30            # a return that failed is tried again after this
LATE_S = 300            # nobody looked for this long: the administrators hear of it
REQUESTS = 20           # per look
KEEP_LOOKS = 20         # the requests of the last looks are judged together
MAX_STEPS = 10
MAX_MINUTES = 1440
ON, OUT = "enable", "maintain"
TOP = {"fortiweb": 9999, "fortiadc": 256}
WORDS = {"audit": "service.traffic_shift", "name": "Traffic shift", "link": "/apps/traffic-shift",
         "still": "The traffic of %(thing)s is not back on the old servers: %(error)s.",
         "late": "SATOM could not watch the traffic shift of %(thing)s, or not bring the traffic back.",
         "overdue": "needs you"}


class ShiftError(mw.MonitorError):
    """Why nothing was changed, in words for the page."""


def thing(win) -> str:
    return "%s (pool %s)" % (win.service, win.target)


def open_ones(appliance_ids=None):
    return mw.active(appliance_ids, KIND)


def on_pool(appliance_id, pool) -> MonitorWindow | None:
    return MonitorWindow.query.filter_by(open_key=_key(appliance_id, pool)).first()


def _key(appliance_id, pool) -> str:
    return "%d:shift:%s" % (appliance_id, pool)


# -- weights ---------------------------------------------------------------- #
def split(old: list, new: list, percent: int, top: int) -> tuple:
    """``(weights of the old, weights of the new)``: the smallest whole numbers
    that give the new servers *percent* and keep the proportions inside both
    groups. Small numbers alternate better than large ones."""
    want = [(100 - percent) / 100 * w / sum(old) for w in old] + [percent / 100 * w / sum(new) for w in new]
    best = None
    for total in range(len(want), 2001):
        got = [max(1, round(total * w)) for w in want]
        if max(got) > top:
            break
        real = sum(got)
        wrong = round(max(abs(g / real - w) for g, w in zip(got, want)), 3)
        if best is None or wrong < best[0]:
            best = (wrong, got)
        if not wrong:
            break
    # proportions the range cannot show (a server 300 times as strong): all equal
    got = best[1] if best else [1] * len(want)
    return got[:len(old)], got[len(old):]


def _eff(value: dict) -> int:
    return value["weight"] if value["status"] == ON else 0


def share(values: dict, some, part) -> float:
    """Percent of the requests that *some* of the members that take *part* get."""
    total = sum(_eff(values[m]) for m in part)
    return round(100 * sum(_eff(values[m]) for m in some) / total, 1) if total else 0.0


def _values(former: dict, old: list, new: list, percent: int, top: int) -> dict:
    """What every member of the pool holds at a step. Members that take no part
    (backup, out of service) keep what they have."""
    out = {m: dict(v) for m, v in former.items()}
    if percent == 100:
        for m in old:
            out[m]["status"] = OUT
        for m in new:
            out[m]["status"] = ON
        return out
    a, b = split([former[m]["weight"] for m in old], [former[m]["weight"] for m in new], percent, top)
    for m, w in zip(old + new, a + b):
        out[m] = {"weight": w, "status": ON}
    return out


def _order(now: dict, want: dict, new) -> list:
    """Members to write, in the order that never sends the new servers more
    than both ends do, and that puts a server in before it takes one out: old
    up, new down, new up, old down."""
    def rank(m):
        up = _eff(want[m]) > _eff(now[m])
        return (1 if not up else 2) if m in new else (0 if up else 3)
    return sorted((m for m in want if want[m] != now[m]), key=lambda m: (rank(m), m))


# -- the device ------------------------------------------------------------- #
def _value(m: dict) -> dict:
    return {"weight": m["weight"], "status": m["own"]}


def _read(appliance, service: str, pool: str) -> tuple:
    """``("found", {member id: row})`` / ``("absent", None)`` / ``("unread", None)``."""
    from .service_owners import Service
    try:
        rows = SS.ask(Service(appliance, service))["members"]
    except Exception as exc:  # noqa: BLE001 -- a dead device is an answer
        logger.info("traffic shift: %s not read: %s", service, exc)
        return ("absent" if "no longer on" in str(exc) else "unread"), None
    return "found", {m["member"]: m for m in rows if m["pool"] == pool}


def _facts(appliance, service: str, members: list) -> dict:
    """``{pool: {method, weighted, sticky, checked, several, used_by}}`` of the
    pools of a service, read from the device."""
    box, names = mw._target(appliance), list(dict.fromkeys(m["pool"] for m in members))
    client = box.build_client(timeout=20.0)
    cached = {p: set(SS.shared_with(_service(appliance, service), [{"pool": p}])) for p in names}
    out = {}
    if appliance.kind == "fortiadc":
        def table(logical):
            rows, err = client.list_with_error(logical)
            if err:
                raise RuntimeError(str(err))
            return {str(r.get("mkey") or ""): r for r in rows if isinstance(r, dict)}
        services, pools, methods = (table(x) for x in (mw.ADC_VS, sm.ADC_POOLS, "load_balance_method"))
        routes = table("load_balance_content_routing")
        vs = services.get(service) or {}
        kind = str((methods.get(str(vs.get("method") or "")) or {}).get("type") or "")
        for p in names:
            via = {n for n, r in routes.items() if r.get("pool") == p}
            used = {n for n, v in services.items() if v.get("pool") == p
                    or via & set(str(v.get("content-routing-list") or "").split())}
            out[p] = {"method": kind or "not known", "weighted": kind == "round-robin",
                      "sticky": str(vs.get("persistence") or ""), "several": True,
                      "checked": (pools.get(p) or {}).get("health_check") == "enable",
                      "used_by": sorted((used | cached[p]) - {service})}
        return out
    pools = {str(r.get("name") or ""): r for r in sm._fwb_rows(client, sm.FWB_POOLS)}
    policies = sm._fwb_rows(client, mw.FWB_POLICY)
    for p in names:
        row = pools.get(p) or {}
        used = {str(r.get("name") or "") for r in policies if r.get("server-pool") == p}
        out[p] = {"method": str(row.get("lb-algo") or "not known"),
                  "weighted": row.get("lb-algo") == "weighted-round-robin",
                  "sticky": str(row.get("persistence") or ""),
                  "several": row.get("server-balance") == "enable", "checked": bool(row.get("health")),
                  "used_by": sorted((used | cached[p]) - {service})}
    return out


def _service(appliance, name):
    from .service_owners import Service
    return Service(appliance, name)


def _health(m: dict, checked: bool) -> str:
    """up | down | unknown. FortiADC also checks a member that is out."""
    if m["health"] == "unknown" and checked and m["hc"]:
        return "up" if m["hc"] == "1" else "down"
    return m["health"]


# -- requests to the service -------------------------------------------------- #
def _send(url: str) -> list:
    from . import service_probe
    with ThreadPoolExecutor(max_workers=5) as threads:
        return list(threads.map(lambda _n: service_probe.probe_url(url, timeout=4), range(REQUESTS)))


def _is_bad(r, base: dict) -> bool:
    """The limits of ``change_check.compare``: no answer, a server error, or an
    answer three times and a second slower than before."""
    return (not r.ok or r.status // 100 > max(3, base["code"] // 100)
            or (r.elapsed_ms > 3 * base["ms"] and r.elapsed_ms - base["ms"] > 1000))


def _baseline(url: str) -> dict | None:
    """How the service answers before the first step; None when it does not
    answer SATOM."""
    got = _send(url) if url else []
    good = [r for r in got if r.ok]
    if not good:
        return None
    base = {"ms": int(statistics.median(r.elapsed_ms for r in good)),
            "code": statistics.mode(r.status for r in good), "n": len(got)}
    return dict(base, bad=sum(_is_bad(r, base) for r in got))


def _verdict(d: dict, percent: float) -> str:
    """Why the last requests are worse than before, or ""."""
    base, n, bad = d["base"], sum(x[0] for x in d["recent"]), sum(x[1] for x in d["recent"])
    # New servers that all fail raise the share of bad answers by *percent*; a
    # third of that is enough, and never more than 2 of 100 are accepted.
    if bad >= 3 and bad / n > base["bad"] / base["n"] + min(0.02, percent / 300):
        return ("%d of the last %d requests to the service failed or were much slower "
                "(before the first step: %d of %d)" % (bad, n, base["bad"], base["n"]))
    return ""


# -- the plan ----------------------------------------------------------------- #
def parse_steps(raw) -> list:
    try:
        steps = [int(x) for x in str(raw or "").replace("%", " ").replace(",", " ").split()]
    except ValueError:
        steps = []
    if not steps or len(steps) > MAX_STEPS or steps[0] < 1 or steps[-1] > 100 \
            or any(b <= a for a, b in zip(steps, steps[1:])):
        raise ShiftError("Write the steps as rising percentages, for example 5, 25, 50, 100 (at most "
                         "%d steps)." % MAX_STEPS)
    return steps


def parse_minutes(raw) -> int:
    try:
        minutes = int(str(raw).strip())
    except ValueError:
        minutes = 0
    if not 1 <= minutes <= MAX_MINUTES:
        raise ShiftError("The time between two steps is 1 to %d minutes." % MAX_MINUTES)
    return minutes


def _ask(service) -> tuple:
    try:
        members = SS.ask(service)["members"]
        return members, _facts(service.appliance, service.name, members)
    except Exception as exc:  # noqa: BLE001
        logger.info("traffic shift: %s: %s", service.name, exc)
        raise ShiftError("The device did not answer, or no longer has this service. Nothing was changed.")


def _never(service, fact: dict) -> str:
    """Why the weights of this pool cannot move traffic at all, or ""."""
    ap = service.appliance
    if ap.kind == "fortiadc" and (ap.vdom or "root") != "root":
        return "SATOM changes weights only in the VDOM root of a FortiADC."
    if not fact["several"]:
        return "This pool is set to a single server, so the device does not share its requests."
    if not fact["weighted"]:
        return ("This service shares its requests by “%s”. That way ignores the weight of a server, so "
                "SATOM cannot move traffic in steps. It works with %s. SATOM does not change this by "
                "itself, because it changes how every user is served." % (
                    fact["method"], "the method Round Robin" if ap.kind == "fortiadc"
                    else "the algorithm Weighted Round Robin"))
    return ""


def pools(service) -> list:
    """What the device answers now, for the page: every pool of the service."""
    members, facts = _ask(service)
    out = []
    for name, fact in facts.items():
        mine = {m["member"]: m for m in members if m["pool"] == name}
        total = sum(_eff(_value(m)) for m in mine.values() if not m["backup"])
        running = on_pool(service.appliance.id, name)
        out.append(dict(fact, pool=name, never=_never(service, fact) or (
            "Its traffic is being moved right now." if running else ""), servers=[
            {"member": k, "address": m["address"], "weight": m["weight"], "backup": m["backup"],
             "in_service": m["own"] == ON and m["status"] == ON, "health": _health(m, fact["checked"]),
             "share": round(100 * _eff(_value(m)) / total, 1) if total and not m["backup"] else 0}
            for k, m in mine.items()]))
    return out


def plan(service, pool: str, new, steps, minutes) -> dict:
    """Everything the person must see before the first change. ``problems`` not
    empty = SATOM does not start. Sends requests to the service, changes nothing."""
    from . import change_check
    steps, minutes, ap = parse_steps(steps), parse_minutes(minutes), service.appliance
    members, facts = _ask(service)
    fact, rows = facts.get(pool), {m["member"]: m for m in members if m["pool"] == pool}
    if fact is None:
        raise ShiftError("%s has no such pool." % service.name)
    if not set(new) <= set(rows):
        raise ShiftError("The pool no longer has one of these servers. Look at it again.")
    checked = fact["checked"]
    health = {k: _health(m, checked) for k, m in rows.items()}
    new = [k for k in rows if k in set(new)]
    old = [k for k, m in rows.items() if k not in new and m["own"] == ON and m["status"] == ON
           and not m["backup"]]
    where = lambda keys: ", ".join(rows[k]["address"] for k in keys)  # noqa: E731
    problems, notes, never = [], [], _never(service, fact)
    if never:
        problems.append(never)
    if not new:
        problems.append("Mark at least one server as new.")
    if not old:
        problems.append("No other server of this pool is in service. SATOM needs an old one, to go back to.")
    elif checked and all(health[k] == "down" for k in old):
        problems.append("The old servers do not pass their health check. There would be nothing to go back to.")
    for k in new:
        if rows[k]["backup"]:
            problems.append("%s is a backup server: it only works when all others fail, whatever its weight."
                            % rows[k]["address"])
        elif rows[k]["own"] == ON != rows[k]["status"]:
            problems.append("The real server of %s is switched off on the device." % rows[k]["address"])
        elif health[k] == "down":
            problems.append("The new server %s does not pass its health check." % rows[k]["address"])
    if on_pool(ap.id, pool):
        problems.append("The traffic of this pool is being moved right now.")
    if _servers_out(ap.id, pool):
        problems.append("A server of this pool is out for maintenance. Wait until SATOM puts it back.")
    if ap.maintenance:
        problems.append("The device is in maintenance.")
    frozen = change_freeze.write_refusal(ap)
    if frozen:
        problems.append(frozen)

    seen, _notes = change_check.picture([ap], {service.name})
    url = (seen.get("%d:%s" % (ap.id, service.name)) or {}).get("url") or ""
    base = _baseline(url)
    if base:
        notes.append("Before the change: %d of %d requests to %s were fine, typically in %d ms. SATOM "
                     "compares with this." % (base["n"] - base["bad"], base["n"], url, base["ms"]))
    elif checked:
        notes.append("The service does not answer SATOM%s, so SATOM can only watch the health check of the "
                     "device." % (" at " + url if url else ""))
    else:
        problems.append("SATOM could not see a problem: the pool has no health check and the service does "
                        "not answer SATOM%s. Add a health check first." % (" at " + url if url else ""))
    if base and base["bad"] * 2 >= base["n"]:
        problems.append("The service already answers badly. Repair it first.")
    if not checked and base and fact["sticky"]:
        problems.append("SATOM could not see a problem of the new servers: the pool has no health check, and "
                        "persistence “%s” may keep its requests on an old server. Add a health check first."
                        % fact["sticky"])
    elif not checked and base:
        notes.append("The pool has no health check. SATOM only sees problems through its own requests.")
    if fact["sticky"]:
        notes.append("Persistence “%s” is on: a user who is already on an old server stays there until the "
                     "session ends. The real share of the new servers rises more slowly than the plan says%s."
                     % (fact["sticky"], ", and the requests of SATOM may always reach the same server"
                        if base else ""))
    if len(facts) > 1:
        notes.append("This service chooses between %d pools by its routing rules. Only this pool changes, and "
                     "the requests of SATOM may go to another one." % len(facts))
    idle = [k for k in rows if k not in old + new]
    if idle:
        notes.append("Not touched, because they are backup or out of service: %s." % where(idle))
    if steps[-1] == 100:
        notes.append("At 100 % the old servers get no new requests (status “maintain”). They stay in the pool.")

    former = {k: _value(m) for k, m in rows.items()}
    lines = []
    for percent in steps if old and new else []:
        v = _values(former, old, new, percent, TOP[ap.kind])
        lines.append({"wanted": percent, "real": share(v, new, old + new), "servers": [
            {"address": rows[k]["address"], "new": k in new, "weight": v[k]["weight"], "out": v[k]["status"] != ON,
             "share": share(v, [k], old + new)} for k in old + new]})
    stamp = hashlib.sha256(json.dumps([former, new, steps, minutes, fact], sort_keys=True).encode()).hexdigest()
    return {"problems": problems, "notes": notes, "shared": fact["used_by"], "steps": lines,
            "minutes": minutes, "now": share(former, new, old + new), "seen": stamp,
            "url": url, "base": base, "checked": checked, "former": former, "old": old, "new": new,
            "address": {k: m["address"] for k, m in rows.items()}}


def _servers_out(appliance_id, pool) -> bool:
    from . import backend_window as bw
    return any(bw._parts(w)[0] == pool for w in bw.open_ones([appliance_id]))


# -- the row ------------------------------------------------------------------ #
def detail(win) -> dict:
    return json.loads(win.detail or "{}")


def _share_now(d: dict) -> float:
    return share(d["now"], d["new"], d["old"] + d["new"])


def _save(win, d: dict) -> None:
    """The row is claimed: a writer that dies frees it after ``mw.CLAIM_S``."""
    win.detail, win.busy_until = json.dumps(d), mw._now() + timedelta(seconds=mw.CLAIM_S)
    db.session.commit()


def _release(win, d: dict) -> None:
    win.detail, win.busy_until = json.dumps(d), None
    db.session.commit()


def _log(d: dict, text: str) -> None:
    d["log"] = (d["log"] + [{"at": _iso(mw._now()), "text": text}])[-60:]


def _iso(at: datetime) -> str:
    return at.isoformat(timespec="seconds")


def _age(stamp: str) -> float:
    return (mw._now() - datetime.fromisoformat(stamp)).total_seconds()


def _finish(win, d: dict, state: str, note: str, by: str, title: str, kind: str) -> str:
    _log(d, note)
    win.detail = json.dumps(d)
    mw._close(win, state, note, by)
    mw._audit(win, {"returned": "end", "changed": "changed_by_hand"}.get(state, state), by=by, note=note,
              former=d["former"], now=d["now"])
    mw._tell(win, title, note, kind)
    return note


# -- writing ------------------------------------------------------------------ #
def _write(win, ap, d: dict, now: dict, want: dict, members) -> str:
    """Write *members* in this order, each read back. "" or the error."""
    for m in members:
        _save(win, d)                                    # a long pool keeps its claim
        try:
            res = sm.set_member(mw._target(ap), {"pool": d["pool"], "member": m}, want[m], expect=now[m])
        except Exception as exc:  # noqa: BLE001
            return "%s: %s" % (type(exc).__name__, exc)
        if not res["ok"]:
            return "%s: %s" % (d["address"][m], res["error"] or "the device refused the change")
    return ""


def _by_hand(d: dict, rows: dict, allowed) -> str:
    """What somebody else changed in the pool, or ""."""
    if set(rows) != set(d["former"]):
        return "The pool has other servers than at the start."
    for m, row in rows.items():
        if _value(row) not in [d[k][m] for k in allowed]:
            return "%s now has weight %d and status %s." % (row["address"], row["weight"], row["own"])
    return ""


def _stop_by_hand(win, d: dict, what: str) -> str:
    return _finish(win, d, "changed", "Somebody changed the pool by hand: %s SATOM stopped and wrote nothing "
                   "more. Before the shift it was: %s." % (what, win.former), "SATOM",
                   "stopped, changed by hand", "warning")


def _gone(win, d: dict) -> str:
    return _finish(win, d, "gone", "The service or its device is no longer there, so SATOM stopped. Before the "
                   "shift the pool was: %s." % win.former, "SATOM", "stopped", "warning")


def _advance(win, ap, d: dict, rows: dict, by: str) -> str:
    """The next step, or the end after the last one. The row is claimed and
    the pool holds what SATOM wrote."""
    i = d["step"] + 1
    if i >= len(d["steps"]):
        done = d["steps"][-1] == 100
        return _finish(win, d, "done", "All new requests go to the new servers. The old ones are out of "
                       "service (maintain) and still in the pool." if done else
                       "Finished: the new servers keep %g %% of the requests." % _share_now(d),
                       by, "finished", "success")
    now = {m: _value(r) for m, r in rows.items()}
    want = _values(d["former"], d["old"], d["new"], d["steps"][i], TOP[win.product])
    with lock_service.acting_as(win.user_id), change_freeze.operation():
        frozen = change_freeze.write_refusal(ap)
        if frozen:
            _pause(win, d, frozen)
            return frozen
        d.update(prev=now, now=want, writing=True)
        error = _write(win, ap, d, now, want, _order(now, want, d["new"]))
    if error:
        logger.warning("traffic shift %s: step %d%%: %s", win.id, d["steps"][i], error)
        return _back(win, ap, d, "the device did not take the step to %d %% (%s)" % (d["steps"][i], error), by)
    d.update(writing=False, step=i, recent=[], strikes=0, good_s=0, last=_iso(mw._now()))
    text = "Step %d of %d: the new servers get %g %% of the requests." % (
        i + 1, len(d["steps"]), share(want, d["new"], d["old"] + d["new"]))
    _log(d, text)
    win.state, win.ends_at = "open", mw._now() + timedelta(seconds=LATE_S)
    _release(win, d)
    mw._audit(win, "step", by=by, step=i + 1, percent=d["steps"][i], weights=want)
    return text


def _pause(win, d: dict, why: str) -> None:
    d.update(phase="paused", why=why)
    _log(d, "Paused: " + why)
    _release(win, d)
    mw._tell(win, "paused", "%s SATOM stays at this step, goes on watching and waits for you." % why, "warning")


@change_freeze.always_passes("traffic shift: back to the old servers")
def _back(win, ap, d: dict, why: str, by: str) -> str:
    """The weights from before, or :func:`monitor_window._failed`: it stays
    open and :func:`tick` tries again."""
    if d["phase"] != "back":
        d.update(phase="back", why=why)
        _log(d, "Going back: %s." % why)
    win.state = "open"
    _save(win, d)
    state, rows = _read(ap, win.service, d["pool"])
    if state == "absent":
        return _gone(win, d)
    if state == "unread":
        return mw._failed(win, ap, "%s did not answer" % ap.name)[1]
    what = _by_hand(d, rows, ("now", "prev", "former"))
    if what:
        return _stop_by_hand(win, d, what)
    now, want = {m: _value(r) for m, r in rows.items()}, d["former"]
    order = _order(now, want, d["new"])
    first = [m for m in order if m in d["old"] and _eff(want[m]) > _eff(now[m])]
    rest = [m for m in order if m not in first]

    def up(keys, got):
        return any(_health(got[m], d["checked"]) == "up" for m in keys)
    # New servers that work are not taken away before an old one works.
    wait = d["checked"] and up(d["new"], rows) and not up(d["old"], rows)
    with mw._past_the_edit_lease(ap, sm.ADC_MEMBERS if ap.kind == "fortiadc" else sm.FWB_MEMBERS, d["pool"]):
        error = _write(win, ap, d, now, want, first)
        if wait and not error:
            for _n in range(5):
                time.sleep(5)
                state, got = _read(ap, win.service, d["pool"])
                if state == "found" and up(d["old"], got):
                    break
            else:
                error = "the old servers do not pass their health check yet, so the new ones keep working"
        error = error or _write(win, ap, d, now, want, rest)
    if error:
        return mw._failed(win, ap, error)[1]
    d.update(now=want, writing=False, phase="returned")
    return _finish(win, d, "returned", "The traffic is back on the old servers, with the weights from before. "
                   "Reason: %s." % d["why"], by, "went back", "info" if d.get("asked") else "danger")


# -- watching ----------------------------------------------------------------- #
def _watch(win, *, by: str = "SATOM", now: bool = False) -> str:
    """One look at a claimed shift, and what follows from it. *now*: a person
    does not want to wait for the time of the step."""
    d, ap = detail(win), db.session.get(Appliance, win.appliance_id) if win.appliance_id else None
    if ap is None:
        return _gone(win, d)
    if d["writing"]:
        return _back(win, ap, d, "SATOM was stopped in the middle of a step", by)
    if d["phase"] == "back":
        return _back(win, ap, d, d["why"], by)
    state, rows = _read(ap, win.service, d["pool"])
    if state == "absent":
        return _gone(win, d)
    if state == "unread":
        d["last"] = _iso(mw._now())
        win.last_error = "%s did not answer" % ap.name
        _release(win, d)
        return win.last_error + ". SATOM asks again."
    what = _by_hand(d, rows, ("now",))
    if what:
        return _stop_by_hand(win, d, what)
    health = {m: _health(r, d["checked"]) for m, r in rows.items()}
    down = [rows[m]["address"] for m in d["new"] if health[m] == "down"]
    d["strikes"] = d["strikes"] + 1 if down else 0
    why = "the new server %s does not pass its health check" % ", ".join(down) if d["strikes"] > 1 else ""
    if d["base"]:
        got = _send(d["url"])
        d["recent"] = (d["recent"] + [[len(got), sum(_is_bad(r, d["base"]) for r in got)]])[-KEEP_LOOKS:]
        why = why or _verdict(d, _share_now(d))
    if why:
        if all(health[m] == "down" for m in d["old"]) and not down:
            d.update(recent=[], last=_iso(mw._now()))
            win.ends_at = mw._now() + timedelta(seconds=LATE_S)
            if d["phase"] != "paused":
                _pause(win, d, "The service got worse, but the old servers do not pass their health check either.")
            else:
                _release(win, d)
            return d["why"]
        return _back(win, ap, d, why, by)
    ready = not down and (not d["checked"] or all(health[m] == "up" for m in d["new"]))
    if ready:
        d["good_s"] += max(0, min(_age(d["last"]), 2 * CHECK_S))     # only the time somebody watched
    d.update(last=_iso(mw._now()), waiting="" if ready else "the health check of the new servers")
    win.ends_at, win.last_error = mw._now() + timedelta(seconds=LATE_S), ""
    _save(win, d)
    if now and not ready:
        _release(win, d)
        raise ShiftError("The new servers did not pass their health check yet. SATOM stays at this step.")
    if ready and (now or (d["phase"] == "run" and d["good_s"] >= d["minutes"] * 60 and not ap.maintenance)):
        if now:
            d.update(phase="run", why="")
        return _advance(win, ap, d, rows, by)
    _release(win, d)
    return ""


def _due(win) -> bool:
    if win.state == "opening":
        return True                 # the claim says whether somebody still works on it
    if detail(win)["phase"] == "back":
        return win.last_try_at is None or not 0 <= (mw._now() - win.last_try_at).total_seconds() < RETRY_S
    return not 0 <= _age(detail(win)["last"]) < CHECK_S


def tick() -> dict:
    """One look at every running shift that is due.
    shortcut: one after another, some seconds each; use threads when more than
    a handful run at the same time."""
    out = {"looked": 0, "failed": 0, "lines": []}
    for win in open_ones().all():
        try:
            if not _due(win) or not mw._claim(win):
                continue
            out["looked"] += 1
            said = _watch(win)
            if said:
                out["lines"].append("%s: %s" % (thing(win), said))
            out["failed"] += bool(win.state in MonitorWindow.ACTIVE and win.last_error)
        except Exception:  # noqa: BLE001 -- one shift never stops the others
            db.session.rollback()     # the claim runs out by itself, then it is tried again
            logger.exception("traffic shift %s", win.id)
            out["failed"] += 1
    return out


# -- what a person does --------------------------------------------------------- #
def start(service, pool: str, new, steps, minutes, reason: str, *, user, seen: str, shared_ok: bool):
    """Store the shift, then take the first step."""
    reason = " ".join((reason or "").split())[:300]
    if not reason:
        raise ShiftError("Write a reason: it is kept in the audit log.")
    p, ap = plan(service, pool, new, steps, minutes), service.appliance
    if p["problems"]:
        raise ShiftError(p["problems"][0])
    if p["seen"] != seen:
        raise ShiftError("The pool changed since you saw the plan. Look at the new plan first.")
    if p["shared"] and not shared_ok:
        raise ShiftError("This pool also works for %s. Confirm that their traffic moves too."
                         % ", ".join(p["shared"]))
    now, former = mw._now(), p["former"]
    d = {"pool": pool, "url": p["url"], "checked": p["checked"], "steps": parse_steps(steps),
         "minutes": p["minutes"], "step": -1, "phase": "run", "why": "", "writing": True, "old": p["old"],
         "new": p["new"], "address": p["address"], "former": former, "prev": former, "now": former,
         "base": p["base"], "recent": [], "strikes": 0, "good_s": 0, "last": _iso(now), "log": []}
    words = ", ".join("%s = %s" % (p["address"][m], v["weight"] if v["status"] == ON else
                                   "%d, %s" % (v["weight"], v["status"])) for m, v in former.items())
    win = MonitorWindow(
        kind=KIND, target=pool, appliance_id=ap.id, device_name=ap.name, product=mw.kind_of(ap),
        service=service.name, field="the weights", former=words[:256], temp="", reason=reason,
        started_by=user.username[:64], user_id=user.id, started_at=now, state="opening",
        ends_at=now + timedelta(seconds=LATE_S), open_key=_key(ap.id, pool), detail=json.dumps(d),
        busy_until=now + timedelta(seconds=mw.CLAIM_S))
    db.session.add(win)
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        if on_pool(ap.id, pool) is None:
            raise
        raise ShiftError("The traffic of this pool is being moved right now.")
    if _servers_out(ap.id, pool):               # taken out since the plan
        mw._close(win, "failed", "A server of the pool is out for maintenance.", user.username)
        raise ShiftError(win.note)
    mw._audit(win, "start", by=user.username, reason=reason, steps=d["steps"], minutes=d["minutes"],
              new=[p["address"][m] for m in p["new"]], former=former)
    state, rows = _read(ap, service.name, pool)
    if state != "found" or _by_hand(d, rows, ("former",)):
        mw._close(win, "failed", "The pool changed, or the device stopped answering.", user.username)
        raise ShiftError(win.note + " Nothing was changed.")
    said = _advance(win, ap, d, rows, user.username)
    if win.state != "open" or detail(win)["phase"] != "run":
        raise ShiftError(said)
    mw._tell(win, "started", "%s moves the traffic of %s to %s: %s, %d minute(s) each. Reason: %s" % (
        user.username, service.name, ", ".join(p["address"][m] for m in p["new"]),
        ", ".join("%d %%" % s for s in d["steps"]), d["minutes"], reason), "info")
    return win


def act(win, what: str, *, user) -> str:
    """``pause`` | ``continue`` | ``next`` | ``back``, asked by a person."""
    for _n in range(20):                        # SATOM may be looking at it right now
        if win.state not in MonitorWindow.ACTIVE:
            raise ShiftError("It has already ended: %s" % win.note)
        if mw._claim(win):
            break
        time.sleep(1)
    else:
        raise ShiftError("SATOM is working on this right now. Try again in a moment.")
    d = detail(win)
    ap = db.session.get(Appliance, win.appliance_id) if win.appliance_id else None
    try:
        if ap is None:
            return _gone(win, d)
        if what == "back":
            state, rows = _read(ap, win.service, d["pool"])
            if state == "found" and d["checked"] and not _by_hand(d, rows, ("now", "prev", "former")):
                h = {m: _health(r, True) for m, r in rows.items()}
                if all(h[m] == "down" for m in d["old"]) and any(h[m] == "up" for m in d["new"]):
                    raise ShiftError("The old servers do not pass their health check and the new ones do. Going "
                                     "back would stop the service. SATOM stays at this step.")
            d["asked"] = True
            return _back(win, ap, d, "%s asked for it" % user.username, user.username)
        if d["phase"] == "back" or d["writing"]:
            raise ShiftError("SATOM is bringing the traffic back to the old servers.")
        if what == "pause":
            d.update(phase="paused", why="%s paused it." % user.username)
            said = "Paused. SATOM stays at this step and goes on watching."
        elif what == "continue":
            d.update(phase="run", why="")
            said = "SATOM goes on with the steps."
        elif what == "next":
            return _watch(win, by=user.username, now=True)
        else:
            raise ShiftError("Unknown operation.")
        _log(d, "%s: %s" % (user.username, said))
        _release(win, d)
        mw._audit(win, what, by=user.username)
        return said
    finally:
        if win.state in MonitorWindow.ACTIVE and win.busy_until is not None:
            win.busy_until = None
            db.session.commit()


# -- for the page --------------------------------------------------------------- #
def public(win) -> dict:
    d, active = detail(win), win.state in MonitorWindow.ACTIVE
    phase = d["phase"] if active else win.state
    shown = d["now"] if not d["writing"] else d["prev"]
    left, part = max(0, int(d["minutes"] * 60 - d["good_s"])), d["old"] + d["new"]
    n, bad = sum(x[0] for x in d["recent"]), sum(x[1] for x in d["recent"])
    return {"id": win.id, "service": win.service, "device": win.device_name, "pool": d["pool"],
            "active": active, "phase": phase, "why": d["why"], "note": win.note, "error": win.last_error if active else "",
            "steps": d["steps"], "step": d["step"], "minutes": d["minutes"], "seconds_left": left,
            "waiting": d.get("waiting") or "", "real": share(shown, d["new"], part), "started": _iso(win.started_at) + "Z",
            "by": win.started_by, "reason": win.reason, "ended": _iso(win.closed_at) + "Z" if win.closed_at else "",
            "requests": n, "bad": bad, "base": d["base"], "looked": d["last"] + "Z",
            "servers": [{"address": d["address"][m], "new": m in d["new"], "weight": shown[m]["weight"],
                         "out": shown[m]["status"] != ON, "share": share(shown, [m], part), "before": d["former"][m]}
                        for m in part],
            "log": [dict(x, at=x["at"] + "Z") for x in d["log"]]}


def listed(appliance_ids) -> list:
    """The running shifts and the last ten that ended, of these devices."""
    q = MonitorWindow.query.filter(MonitorWindow.kind == KIND, MonitorWindow.detail != "",
                                   MonitorWindow.appliance_id.in_(list(appliance_ids) or [-1]))
    ended = q.filter(MonitorWindow.closed_at.isnot(None)).order_by(MonitorWindow.closed_at.desc()).limit(10)
    return [public(w) for w in open_ones(appliance_ids).all() + ended.all()]
