"""Per-USER settings (DB-backed, no cookie).

User settings live in the ``user_settings`` table (``UserSetting.get/set``),
keyed by ``(user_id, key)`` — distinct from the GLOBAL ``app_settings`` table
that ``settings_store`` manages. Today the only user setting is the personal
top-bar **banner** per product; ``about`` is informational (nothing to store).

Banner templates themselves are shared chrome, so we reuse ``BANNER_TEMPLATES``
/ ``BANNER_DEFAULT`` from the global store. A user with no saved choice falls
back to the global banner, then to the product default — so existing installs
keep their look until each user picks their own.
"""
from __future__ import annotations

from typing import Any

from ..models import AppSetting, UserSetting
from . import settings_store as _g

K_BANNER_PREFIX = "branding.banner."   # + fortiweb|fortiadc -> template id
PRODUCTS = _g.BANNER_PRODUCTS


def banner_template(user_id: int, product: str) -> str:
    """The user's chosen template id for ``product`` (DB), else the global /
    default template."""
    val = _g.resolve_banner_template(
        UserSetting.get(user_id, K_BANNER_PREFIX + product))
    if val in _g.BANNER_TEMPLATES:
        return val
    return _g.banner_template(product)


def banner_bg(user_id: int, product: str) -> str:
    return _g.BANNER_TEMPLATES[banner_template(user_id, product)]["bg"]


def all_banners(user_id: int) -> dict[str, str]:
    return {p: banner_template(user_id, p) for p in PRODUCTS}


def save_banners(user_id: int, mapping: dict[str, Any]) -> None:
    for product, tpl in (mapping or {}).items():
        if product in PRODUCTS and tpl in _g.BANNER_TEMPLATES:
            UserSetting.set(user_id, K_BANNER_PREFIX + product, tpl)


# ---------------------------------------------------------------------------
# Architecture / Fleet-map filters (per user, DB-backed JSON)
# ---------------------------------------------------------------------------
import json as _json

K_ARCH_FILTERS = "architecture.filters"
_ARCH_KEYS = ("zone", "line", "department", "text", "status",
              "kind", "firmware", "data", "proto", "waf", "view")


def architecture_filters(user_id: int) -> dict:
    """The user's saved Fleet-map filters, or empty strings. Tolerant of a
    missing/corrupt row."""
    raw = UserSetting.get(user_id, K_ARCH_FILTERS)
    out = {k: "" for k in _ARCH_KEYS}
    if raw:
        try:
            data = _json.loads(raw)
            for k in _ARCH_KEYS:
                v = data.get(k)
                if isinstance(v, str):
                    out[k] = v
        except Exception:
            pass
    return out


def save_architecture_filters(user_id: int, mapping: dict) -> None:
    clean = {k: str((mapping or {}).get(k) or "") for k in _ARCH_KEYS}
    UserSetting.set(user_id, K_ARCH_FILTERS, _json.dumps(clean))


# ---------------------------------------------------------------------------
# Language (per user, DB-backed)
# ---------------------------------------------------------------------------
from . import langs as _langs                                    # noqa: E402

K_LANG = "i18n.lang"


def language(user_id: int) -> str:
    """The language this user picked in their profile, or ``""`` when they
    never picked one.

    Empty is NOT the same as ``"en"``. A user who has never answered the
    question must still be asked it where the answer is consequential -- the
    change document is written in one language and *signed* in it -- while a
    user who deliberately picked English must never be asked again. Collapsing
    the two into the default makes the setting unobservable: "no preference"
    and "prefers the default" would render identically, so the profile could
    never show which one is true.
    """
    raw = UserSetting.get(user_id, K_LANG)
    return _langs.normalize(raw) if _langs.is_supported(raw) else ""


def save_language(user_id: int, code) -> str:
    """Persist ``code`` as this user's language; return what was stored.

    A blank or unsupported code CLEARS the preference instead of storing the
    default. "No preference" is a choice the profile offers explicitly, and
    writing ``en`` for it would answer the question the user just un-answered
    -- silently, and in the language they did not choose.
    """
    value = _langs.normalize(code) if _langs.is_supported(code) else ""
    UserSetting.set(user_id, K_LANG, value)
    return value


def language_usage() -> dict:
    """``{code: how many users picked it}`` -- only languages somebody chose.

    The admin console shows this beside each availability switch because
    withdrawing a language is not a display tweak: it changes the language
    other people's pages render in. An operator should read "2 users" before
    clicking, not discover it from a ticket afterwards.

    Blank rows ("no preference") are not counted -- they are not a pick -- and
    a row naming a language the registry no longer knows is ignored rather than
    reported under a code nothing can label.
    """
    out: dict = {}
    try:
        rows = UserSetting.query.filter_by(key=K_LANG).all()
    except Exception:  # noqa: BLE001 — a count must not break the console
        return out
    for row in rows:
        raw = getattr(row, "value", "")
        if not _langs.is_supported(raw):
            continue
        code = _langs.normalize(raw)
        out[code] = out.get(code, 0) + 1
    return out


# ---------------------------------------------------------------------------
# Calendar visibility (per user, DB-backed)
# ---------------------------------------------------------------------------

K_CALENDAR_OFF = "calendar.disabled"


def calendar_enabled(user_id: int) -> bool:
    """Is the Calendar switched ON for this user? Default: yes.

    THE ROW STORES "SWITCHED OFF", NOT "SWITCHED ON", and that direction is the
    whole correctness of the default. Every user who has never opened their
    profile has no row at all; a key meaning "enabled" would read as absent ->
    false, and the feature would vanish for the entire install the moment this
    preference shipped. Storing the deviation from the default means a missing
    row is the default -- the same shape ``wpp.hide_default`` already uses.

    A broken row, a fresh install mid-migration or a missing table degrades to
    ON: this is a display preference, and the failure that hides a page nobody
    asked to hide is worse than the failure that shows one.
    """
    try:
        return UserSetting.get(user_id, K_CALENDAR_OFF, "0") != "1"
    except Exception:  # noqa: BLE001 - a preference must not break the chrome
        return True


def save_calendar_enabled(user_id: int, on: bool) -> bool:
    """Persist the switch; return what is now in force.

    Writes "0" rather than deleting the row when the calendar is switched back
    on: the row is the record that this user answered the question, and the
    audit line beside it is only readable next to a value.
    """
    value = "0" if on else "1"
    UserSetting.set(user_id, K_CALENDAR_OFF, value)
    return value != "1"


# ---------------------------------------------------------------------------
# Muted notification categories (per user, DB-backed)
# ---------------------------------------------------------------------------

K_NOTIFY_MUTED = "notify.muted"


def _known_categories() -> set[str]:
    from . import notification_guide as _guide
    return set(_guide.CATEGORY_LABEL)


def muted_categories(user_id: int) -> set[str]:
    """Bell categories this user switched off. Default: none.

    Stored as the deviation from the default (a JSON list of the muted keys),
    the same direction as ``calendar.disabled``: a user who never opened the
    card has no row and receives everything.

    Only keys the guide still knows are returned. A category renamed or
    removed later must not keep silencing whatever ends up under a new key,
    and ``other`` (results of the user's own jobs, bug reports, Wiki) can
    never be muted, whatever the row says. A broken row degrades to "nothing
    muted": a lost preference costs a few notices; a preference that silences
    findings nobody asked to silence costs the finding.
    """
    try:
        raw = UserSetting.get(user_id, K_NOTIFY_MUTED)
        if not raw:
            return set()
        import json as _json
        got = _json.loads(raw)
        if not isinstance(got, list):
            return set()
        return {str(k) for k in got} & _known_categories()
    except Exception:  # noqa: BLE001 - a preference must not stop a notice
        return set()


def save_muted_categories(user_id: int, keys) -> list[str]:
    """Persist the muted set; return what is now in force (sorted).

    Unknown keys are dropped, not stored. An empty set is written as ``[]``
    rather than deleting the row, so the audit line beside it stays readable
    next to a value.
    """
    import json as _json
    clean = sorted({str(k) for k in (keys or [])} & _known_categories())
    UserSetting.set(user_id, K_NOTIFY_MUTED, _json.dumps(clean))
    return clean


# ---------------------------------------------------------------------------
# Pages with a browser tab of their own: Plugin Studio, Diagrams, Observability
# ---------------------------------------------------------------------------

#: The user's row (UserSetting) and the installation's default (AppSetting).
K_OWN_TAB = "ui.own_tab"

#: close = new tab, and Back to SATOM closes it; keep = new tab, and Back to
#: SATOM opens the console in it; same = no new tab. The first is the default.
OWN_TAB_MODES = ("close", "keep", "same")


def own_tab_default() -> str:
    """What the installation does for a user who did not choose."""
    raw = AppSetting.get(K_OWN_TAB)
    return raw if raw in OWN_TAB_MODES else OWN_TAB_MODES[0]


def save_own_tab_default(mode) -> str:
    value = mode if mode in OWN_TAB_MODES else OWN_TAB_MODES[0]
    AppSetting.set(K_OWN_TAB, value)
    return value


def own_tab_choice(user_id: int) -> str:
    """This user's own choice, ``""`` when they follow the installation."""
    raw = UserSetting.get(user_id, K_OWN_TAB)
    return raw if raw in OWN_TAB_MODES else ""


def save_own_tab_choice(user_id: int, mode) -> str:
    value = mode if mode in OWN_TAB_MODES else ""
    UserSetting.set(user_id, K_OWN_TAB, value)
    return value


def own_tab(user_id: int) -> str:
    """The mode in force for this user."""
    return own_tab_choice(user_id) or own_tab_default()
