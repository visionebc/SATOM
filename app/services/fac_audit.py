"""Who is in a FortiAuthenticator group, with what second factor, and what changed.

READING
-------
:func:`read` asks the appliance once for memberships, groups, users of every
source and tokens. Two facts of the product, measured on fac01 (8.0.3):

* ``/localusers/`` leaves administrator accounts out (``fac_directory`` has the
  story), so the memberships say WHO is in a group and the user lists only add
  what they know. A member without a user record is shown as "not given", never
  as "has no second factor".
* No resource gives the date of a user's last sign-in. The only trace is
  ``last_used_at`` of a FortiToken. The page says so.

KEEPING
-------
A scheduled run stores one row per day and group (who was in it, with each
person's findings) and one row per change; the report of a period and the
acknowledgements are read from there.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from . import studio_flow as F

NOT_GIVEN = "not given"
NO_DETAILS = "account details not given"
#: Member lists are cut in parts this long: a store value holds 64 KB.
PART = 200
KEEP_DAYS = 400

SOURCES = (("localusers", "Local"), ("ldapusers", "LDAP"), ("radiususers", "RADIUS"))


def _norm(v) -> str:
    return str(v or "").strip()


def _uri(v) -> str:
    return _norm(v).rstrip("/")


def read(client) -> dict:
    """``{members: {group: [username]}, users: {username: row}, tokens, licence,
    problems, inactivity}``. No membership list = no audit (an error)."""
    def rows(name):
        got, err = client.list_path_with_error("/api/v1/%s/" % name, limit=0)
        return [r for r in got or [] if isinstance(r, dict)], str(err or "").split("\n")[0][:160]
    out = {"members": {}, "users": {}, "tokens": [], "licence": {}, "problems": [],
           "inactivity": None}
    groups, err = rows("usergroups")
    if err:
        raise F.FlowError("FortiAuthenticator did not give its groups: %s" % err)
    by_uri = {_uri(g.get("resource_uri")): _norm(g.get("name")) for g in groups}
    out["members"] = {n: [] for n in by_uri.values() if n}
    member_rows, err = rows("localgroup-memberships")
    if err:
        raise F.FlowError("FortiAuthenticator did not give the members of its groups: %s" % err)

    def put(group, user):
        if user and user not in out["members"].setdefault(group, []):
            out["members"][group].append(user)
    for r in member_rows:
        put(_norm(r.get("group_name")) or by_uri.get(_uri(r.get("group")), ""),
            _norm(r.get("username")))
    for name, label in SOURCES:
        got, err = rows(name)
        if err:
            out["problems"].append("the list of %s users was refused: %s" % (label, err))
        for u in got:
            user = _norm(u.get("username"))
            if not user:
                continue
            out["users"].setdefault(user, dict(u, _source=label))
            for g in u.get("user_groups") or []:
                if by_uri.get(_uri(g)):
                    put(by_uri[_uri(g)], user)
    out["tokens"], err = rows("fortitokens")
    if err:
        out["problems"].append("the list of FortiTokens was refused: %s" % err)
        out["tokens"] = None
    lic, err = rows("fortitokenmobilelicenses")
    out["licence"] = lic[0] if lic and not err else {}
    lock, err = rows("userlockoutpolicy")
    if lock and not err and lock[0].get("inactivity_lockout"):
        out["inactivity"] = lock[0].get("inactivity_lockout_period")
    return out


def _date(v):
    try:
        return datetime.fromisoformat(_norm(v).replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def person(data: dict, user: str, *, now: datetime | None = None, stale_days: int = 90) -> dict:
    """One member as the audit sees them; ``problems`` are the findings."""
    now = now or datetime.utcnow()
    u = data["users"].get(user)
    if u is None:
        return {"user": user, "name": "", "source": NOT_GIVEN, "factor": NOT_GIVEN,
                "state": NOT_GIVEN, "last": NOT_GIVEN, "problems": [], "unknown": True}
    serial = _norm(u.get("token_serial"))
    token = next((t for t in data["tokens"] or [] if _norm(t.get("serial")) == serial), {}) \
        if serial else {}
    has = bool(u.get("token_auth")) or bool(u.get("fido"))
    factor = " ".join(x for x in ("passkey (FIDO)" if u.get("fido") else "",
                                  _norm(u.get("token_type")) if u.get("token_auth") else "",
                                  serial) if x) if has else "none"
    ends = _date(u.get("expires_at"))
    used = _date(token.get("last_used_at"))
    problems, state = [], []
    if not has:
        problems.append("no second factor")
    if u.get("active") is False:
        reason = _norm(u.get("reason"))
        state.append("disabled" + (" (%s)" % reason if reason else ""))
        problems.append("disabled account")
    if ends and ends < now:
        state.append("expired on %s" % ends.date())
        problems.append("expired account")
    elif ends:
        state.append("active until %s" % ends.date())
    if u.get("is_locked"):
        state.append("locked")
    if used and used < now - timedelta(days=stale_days):
        problems.append("token not used for %d days" % (now - used).days)
    return {"user": user,
            "name": _norm(u.get("display_name")) or " ".join(
                x for x in (_norm(u.get("first_name")), _norm(u.get("last_name"))) if x),
            "source": u.get("_source") or "", "factor": factor or "yes",
            "state": ", ".join(state) or "active",
            "last": "token used on %s" % used.date() if used else NOT_GIVEN,
            "problems": problems, "unknown": False}


def group(data: dict, name: str, **kw) -> list[dict]:
    if name not in data["members"]:
        raise F.FlowError("the FortiAuthenticator has no group %r (it has: %s)" % (
            name, ", ".join(sorted(data["members"])) or "none"))
    return [person(data, u, **kw) for u in sorted(data["members"][name], key=str.lower)]


def rows(people: list) -> list[dict]:
    return [{"Member": p["user"], "Name": p["name"], "Findings": ", ".join(p["problems"]) or (
        NO_DETAILS if p["unknown"] else "none"), "Second factor": p["factor"],
        "Account": p["state"], "Last sign-in": p["last"], "Kind": p["source"]} for p in people]


def notable(p: dict) -> list:
    """What is stored and compared of a person: without details, "no problem" would be a lie."""
    return p["problems"] or ([NO_DETAILS] if p["unknown"] else [])


def changes(before: dict, now: dict) -> list[dict]:
    """Pure. ``{user: [problems]}`` of the last stored day and of today."""
    out = []
    for u in sorted(set(now) - set(before), key=str.lower):
        extra = " (%s)" % ", ".join(now[u]) if now[u] else ""
        out.append({"user": u, "what": "new member" + extra})
    for u in sorted(set(before) - set(now), key=str.lower):
        out.append({"user": u, "what": "no longer a member"})
    for u in sorted(set(now) & set(before), key=str.lower):
        # "token not used for N days" counts up every day: compare it without N
        def kinds(ps):
            return {("token not used" if p.startswith("token not used") else p): p for p in ps}
        a, b = kinds(before[u]), kinds(now[u])
        out += [{"user": u, "what": "now: " + b[k]} for k in b if k not in a]
        out += [{"user": u, "what": "solved: " + k} for k in a if k not in b and NO_DETAILS not in b]
    return out


# --------------------------------------------------------------------------- #
#  the stored days                                                             #
# --------------------------------------------------------------------------- #
#: The store: ``rec`` = ``day`` or ``change``.
COLUMNS = (("rec", "text"), ("device", "number"), ("device_name", "text"), ("grp", "text"),
           ("day", "text"), ("part", "number"), ("count", "number"), ("members", "json"),
           ("at", "text"), ("member", "text"), ("what", "text"), ("ack_by", "text"),
           ("ack_at", "text"), ("ack_note", "text"))


def _where(rec, device_id, name) -> dict:
    return {"rec": rec, "device": int(device_id), "grp": name}


def last_day(st, device_id, name, until: str = "") -> tuple[str, dict]:
    """``(day, {user: [problems]})`` of the last stored day (not after *until*)."""
    from . import studio_store as SS
    got = SS.query(st, _where("day", device_id, name), limit=SS.MAX_QUERY_LIMIT)
    days = sorted({r["day"] for r in got if not until or r["day"] <= until})
    if not days:
        return "", {}
    members = {}
    for r in got:
        if r["day"] == days[-1]:
            for m in r["members"] or []:
                members[m["u"]] = m.get("p") or []
    return days[-1], members


def keep_day(st, device_id, device_name, name, people, by, day="") -> None:
    """Today's list replaces an earlier one of today; days older than
    :data:`KEEP_DAYS` leave."""
    from . import studio_store as SS
    day = day or datetime.utcnow().strftime("%Y-%m-%d")
    where = _where("day", device_id, name)
    old = (datetime.utcnow() - timedelta(days=KEEP_DAYS)).strftime("%Y-%m-%d")
    for d in {r["day"] for r in SS.query(st, where, limit=SS.MAX_QUERY_LIMIT)
              if r["day"] == day or r["day"] < old}:
        SS.delete_where(st, dict(where, day=d))
    slim = [{"u": p["user"], "p": notable(p)} for p in people]
    SS.insert_many(st, [dict(where, day=day, device_name=device_name, part=i // PART,
                             count=len(slim), members=slim[i:i + PART])
                        for i in range(0, max(1, len(slim)), PART)], by)


def keep_changes(st, device_id, device_name, name, found, by) -> None:
    from . import studio_store as SS
    at = datetime.utcnow().strftime("%Y-%m-%d %H:%M")
    if found:
        SS.insert_many(st, [dict(_where("change", device_id, name), at=at, device_name=device_name,
                                 member=c["user"], what=c["what"], ack_by="", ack_at="",
                                 ack_note="") for c in found], by)


def change_rows(st, device_id, name, since: str, until: str) -> list[dict]:
    from . import studio_store as SS
    got = SS.query(st, _where("change", device_id, name), limit=SS.MAX_QUERY_LIMIT)
    got = [r for r in got if since <= r["at"][:10] <= until]
    got.sort(key=lambda r: r["at"], reverse=True)
    return [{"When (UTC)": r["at"], "Member": r["member"], "Change": r["what"],
             "Seen by": ("%s, %s" % (r["ack_by"], r["ack_at"])) if r["ack_by"] else "nobody yet",
             "Note": r["ack_note"] or "", "_id": r["_id"], "_open": not r["ack_by"]} for r in got]


def acknowledge(st, device_id, name, ids: list, note: str, by: str) -> int:
    """Sign the open changes *ids* (empty = every open one of the group)."""
    from . import studio_store as SS
    at = datetime.utcnow().strftime("%Y-%m-%d %H:%M")
    n = 0
    for r in SS.query(st, _where("change", device_id, name), limit=SS.MAX_QUERY_LIMIT):
        if r["ack_by"] or (ids and r["_id"] not in ids):
            continue
        SS.update(st, r["_id"], {"ack_by": by, "ack_at": at, "ack_note": note[:500]}, by)
        n += 1
    return n


# --------------------------------------------------------------------------- #
#  tokens and accounts of the whole appliance                                  #
# --------------------------------------------------------------------------- #
#: Token states that are in order; anything else is shown as it came.
FINE = ("assigned", "available", "active", "")


def token_findings(data: dict, *, stale_days: int, now: datetime | None = None) -> list[dict]:
    """``[{finding, what, why, key}]``."""
    out = []

    def add(finding, what, why):
        out.append({"finding": finding, "what": what, "why": why,
                    "key": "%s: %s" % (finding, what)})
    owners = {_norm(u.get("token_serial")): n for n, u in data["users"].items()
              if _norm(u.get("token_serial"))}
    for t in data["tokens"] or []:
        serial = _norm(t.get("serial"))
        status, owner = _norm(t.get("status")).lower(), owners.get(serial)
        kind = _norm(t.get("type")) or "FortiToken"
        if t.get("locked"):
            add("Token locked", serial, "%s%s" % (kind, ", of %s" % owner if owner else ""))
        if status not in FINE:
            add("Token pending" if "pend" in status or status == "new" else "Token with a problem",
                serial, "the FortiAuthenticator says %r%s" % (
                    status, ", of %s" % owner if owner else ""))
        elif not owner and status != "assigned":
            add("Token not assigned", serial, "no user has this token (%s)" % kind)
        elif not owner:
            add("Token of an unknown user", serial, "it is assigned, but not to a user this "
                                                    "FortiAuthenticator lists")
    for n in sorted(data["users"], key=str.lower):
        p = person(data, n, now=now, stale_days=stale_days)
        if "no second factor" in p["problems"]:
            add("User without a second factor", n, "%s user, %s" % (p["source"], p["state"]))
        for x in p["problems"]:
            if x.startswith("token not used"):
                add("Account not used", n, x)
            elif x in ("disabled account", "expired account"):
                add("Account switched off", n, p["state"])
    return out
