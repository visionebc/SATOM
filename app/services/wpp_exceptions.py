"""Desired-state WAF / signature carve-outs — catalog, field specs & store.

The web port of the desktop ``services.exceptions`` + the Exceptions page
catalog. It does three things, all device-free (the device stays source of
truth; pushing a carve-out onto a box is a separate, later step):

* **CATALOG** — the menu of carve-out TYPES the operator can author, grouped the
  FortiWeb way and split into WAF *exceptions* and *signature* customisations.
* **FIELD_SPECS** — the curated, FortiWeb-faithful field set per type (labels +
  widgets + enums, from the 7.6.4 admin guide / SDK), so the authoring form
  renders proper inputs instead of raw JSON. A type with no spec falls back to a
  free-form key/value editor — nothing is ever un-authorable.
* **store** — CRUD over ``WppException`` + the per-Server-Policy junction
  (``WppExceptionPolicy``), the alignment report, and the clean-migration purge.

Why it exists: a Web Protection Profile is usually SHARED, so an exception on it
applies to every policy that binds it and FortiWeb cannot say which policy a
carve-out was authored for. This records that intent. NEVER secrets.
"""
from __future__ import annotations

import json
from typing import Any

from ..models import WppException, WppExceptionPolicy, db

CAT_EXCEPTION = WppException.CAT_EXCEPTION
CAT_SIGNATURE = WppException.CAT_SIGNATURE

# FortiWeb hard cap: a signature set's ``filter_list`` (per-signature exception
# entries) holds at most 128 rows — verified live on fw1 7.6.8 and documented in
# the admin guide. Surfaced on the inject flow so the operator sees headroom.
SIG_FILTER_MAX = 128


def template_lock_error(wpp_mkey: str, appliance_id=None) -> str:
    """Team rule 2: a template-managed WPP stays CLEAN — no carve-outs on it.

    Returns a non-empty, human-readable reason when ``wpp_mkey`` names a Web
    Protection Profile governed by an APPROVED template (the same lock objedit
    enforces). Empty string = not locked."""
    if not wpp_mkey:
        return ""
    from .templates import managed_wpp_names
    if str(wpp_mkey) in managed_wpp_names(appliance_id):
        return ('"%s" is a template-managed Web Protection Profile — templates '
                'stay clean (no exceptions). Clone it for the Server Policy and '
                'author the carve-out on the clone.' % wpp_mkey)
    return ""


# --------------------------------------------------------------------------- #
#  Type catalog (GUI group · label · spec key · category)                       #
# --------------------------------------------------------------------------- #
def _t(key, label, group, category):
    return {"key": key, "label": label, "group": group, "category": category}


EXCEPTION_TYPES: list[dict] = [
    _t("http_constraint_exception_item", "HTTP Protocol Constraints", "Standard Protection", CAT_EXCEPTION),
    _t("allow_method_exception_item", "Allow Method", "Standard Protection", CAT_EXCEPTION),
    _t("geo_ip_exception_member_item", "Geo IP Block List", "Standard Protection", CAT_EXCEPTION),
    _t("syntax_exception_item", "Syntax-Based Detection", "Standard Protection", CAT_EXCEPTION),
    _t("bot_exception_element_item", "Bot Mitigation", "Standard Protection", CAT_EXCEPTION),
    _t("http_header_security_exception_item", "HTTP Header Security", "Client-Side Security", CAT_EXCEPTION),
    _t("cookie_security_exception_item", "Cookie Security", "Client-Side Security", CAT_EXCEPTION),
    _t("url_enc_exc_item", "URL Encryption", "Advanced Protection", CAT_EXCEPTION),
    _t("link_cloak_exc_item", "Link Cloaking", "Advanced Protection", CAT_EXCEPTION),
    _t("file_exception_item", "File Security", "Advanced Protection", CAT_EXCEPTION),
]

SIGNATURE_TYPES: list[dict] = [
    _t("signature_filter_item", "Signature Exception (per-id)", "Signature", CAT_SIGNATURE),
    _t("signature_disable_item", "Disabled Signature", "Signature", CAT_SIGNATURE),
    _t("signature_alert_only_item", "Alert-Only Signature", "Signature", CAT_SIGNATURE),
    _t("signature_subclass_disable_item", "Disabled Sub-Class", "Signature", CAT_SIGNATURE),
    # --- Custom Signature (Web Protection > Known Attacks > Custom Signature).
    # Verified against a live FortiWeb 7.6.8 (fortiweb12, 192.0.2.13):
    #   waf/custom-protection-rule   -> the signature itself
    #     .../meet-condition         -> its AND-ed condition rules
    #   waf/custom-protection-group  -> a named bundle of rules (type-list)
    #   waf/signature.custom-protection-group -> the SCALAR field that binds a
    #     group into a signature policy; the WPP then names that policy in
    #     ``signature-rule``. That is the whole "who has this signature" chain
    #     and it is why a custom signature is NOT reachable from the WPP.
    _t("custom_signature_item", "Custom Signature", "Custom Signature", CAT_SIGNATURE),
    _t("custom_signature_condition_item", "Custom Signature Condition",
       "Custom Signature", CAT_SIGNATURE),
    _t("custom_signature_group_item", "Custom Signature Group",
       "Custom Signature", CAT_SIGNATURE),
    _t("signature_class_action", "Class Action Override", "Signature", CAT_SIGNATURE),
]

CATALOG: list[dict] = EXCEPTION_TYPES + SIGNATURE_TYPES
_BY_KEY: dict[str, dict] = {t["key"]: t for t in CATALOG}


def catalog(category: str | None = None) -> list[dict]:
    if category is None:
        return list(CATALOG)
    return [t for t in CATALOG if t["category"] == category]


def canonical_type(key: str) -> str:
    """Resolve a stored exc_type through :data:`TYPE_ALIASES`."""
    k = (key or "").strip()
    return TYPE_ALIASES.get(k, k)


def type_for(key: str) -> dict | None:
    return _BY_KEY.get(canonical_type(key))


def category_for(key: str) -> str:
    t = _BY_KEY.get(canonical_type(key))
    return t["category"] if t else CAT_EXCEPTION


def groups(category: str) -> list[str]:
    """Ordered, de-duplicated GUI groups present for a category (for the picker)."""
    seen: list[str] = []
    for t in catalog(category):
        if t["group"] not in seen:
            seen.append(t["group"])
    return seen


# --------------------------------------------------------------------------- #
#  Field specs (FortiWeb 7.6.4 admin guide / SDK). widget ∈ text|enum|toggle.   #
# --------------------------------------------------------------------------- #
def _f(key, label, widget="text", options=None):
    return {"key": key, "label": label, "widget": widget, "options": options or []}


# Device tokens of a signature exception's ``http-method``, read from the CLI
# tree of 7.6.8 AND 8.0.6 (api_library ``waf/signature/filter_list``,
# cli_type ``option`` = ONE value). The box stores them lower-case; the GUI
# prints them upper-case. The generated WAF catalog has no enum for this key,
# so without this the form offered a free-text box nobody could fill right.
HTTP_METHOD_TOKENS = ["get", "post", "head", "options", "trace", "connect",
                      "delete", "put", "patch", "others"]

# One line under the input: where the operator gets the value from.
FIELD_HINTS: dict[str, str] = {
    "signature_id": ("The signature that blocked the request: the Signature ID "
                     "column of the Attack log (Create exception there fills "
                     "this form). Browse… picks it from the signature index "
                     "by id, attack class or description."),
    "http-method": ("The method of the blocked request (Attack log, HTTP "
                    "Method column). The signature is skipped only for "
                    "requests using this method."),
}


FIELD_SPECS: dict[str, list[dict]] = {
    "signature_filter_item": [
        _f("signature_id", "Signature ID"),
        _f("match-target", "Element Type", "enum",
           ["HTTP_METHOD", "CLIENT_IP", "HOST", "URI", "FULL_URL", "PARAMETER",
            "COOKIE", "HTTP_HEADER", "JSON_ELEMENTS"]),
        _f("operator", "Operation", "enum",
           ["STRING_MATCH", "REGEXP_MATCH", "EQ", "NE", "INCLUDE", "EXCLUDE"]),
        dict(_f("http-method", "HTTP Method", "enum", HTTP_METHOD_TOKENS),
             option_labels={m: m.upper() for m in HTTP_METHOD_TOKENS}),
        _f("ip", "Client IP"),
        _f("name", "Name"),
        _f("value-check", "Check Value", "toggle"),
        _f("value", "Value"),
        _f("concatenate-type", "Concatenate", "enum", ["AND", "OR"]),
    ],
    "http_constraint_exception_item": [
        _f("host-status", "Host Status", "toggle"), _f("host", "Host"),
        _f("source-ip-status", "Source IP Status", "toggle"), _f("source-ip", "Source IP"),
        _f("request-type", "Request Type", "enum", ["plain", "regular"]),
        _f("request-file", "URL Pattern"),
    ],
    "allow_method_exception_item": [
        _f("host-status", "Host Status", "toggle"), _f("host", "Host"),
        _f("request-type", "Type", "enum", ["plain", "regular"]),
        _f("request-file", "URL Pattern"),
        _f("allow-request", "Allow Method Exception (space-separated)"),
    ],
    "geo_ip_exception_member_item": [_f("ip", "IP / IP Range")],
    "syntax_exception_item": [
        _f("match-target", "Element Type", "enum",
           ["HOST", "URI", "FULL-URL", "PARAMETER", "COOKIE"]),
        _f("operator", "Operation", "enum", ["STRING_MATCH", "REGEXP_MATCH"]),
        _f("value-name", "Name"), _f("value-check", "Check Value", "toggle"),
        _f("value", "Value"), _f("attack-type", "Attack Type"),
        _f("concatenate-type", "Concatenate", "enum", ["AND", "OR"]),
    ],
    "bot_exception_element_item": [
        _f("match-target", "Element Type", "enum",
           ["Client IP", "Host", "URI", "Full URL", "Parameter", "Cookie"]),
        _f("operator", "Operation"), _f("ip-range", "Client IP"),
        _f("value-name", "Name"), _f("value-check", "Check Value", "toggle"),
        _f("value", "Value"), _f("concatenate-type", "Concatenate", "enum", ["and", "or"]),
    ],
    "http_header_security_exception_item": [
        _f("client-ip-status", "Client IP", "toggle"), _f("client-ip", "IPv4/IPv6/Range"),
        _f("request-url-type", "Request URL Type", "enum", ["plain", "regular"]),
        _f("request-url-pattern", "Request URL"),
    ],
    "cookie_security_exception_item": [
        _f("cookie-name", "Cookie Name"), _f("cookie-domain", "Cookie Domain"),
        _f("cookie-path", "Cookie Path"),
    ],
    "url_enc_exc_item": [
        _f("url-type", "Type", "enum", ["plain", "regular"]), _f("url-pattern", "Request URL"),
    ],
    "link_cloak_exc_item": [
        _f("url-type", "Type", "enum", ["plain", "regular"]), _f("url-pattern", "URL Pattern"),
    ],
    "file_exception_item": [
        _f("file-name", "File Name"), _f("md5", "MD5"), _f("comment", "Comment"),
    ],
    "signature_disable_item": [_f("signature_id", "Signature ID")],
    "signature_alert_only_item": [_f("signature_id", "Signature ID")],
    "signature_subclass_disable_item": [_f("sub_class_id", "Sub-Class ID")],
    # Custom Signature — parent object. Field names are the device's own
    # (read back live); enum tokens come from the generated SDK catalog
    # (``waf_specs.json``: 23 kinds share the action set, 29 the severity set,
    # 1 the threat-weight set) rather than from the admin guide's GUI labels.
    # ``alert``/``Medium``/``moderate`` were additionally confirmed on the wire.
    "custom_signature_item": [
        _f("name", "Name"),
        # The admin guide calls this "Direction" and labels the choices
        # "Request" / "Response"; the device field is ``type`` and the tokens
        # are lowercase. Storing the GUI label here would produce a payload the
        # box rejects, which is the class of defect this catalog exists to stop.
        _f("type", "Direction", "enum", ["request", "response"]),
        # Read off ``set action ?`` on fortiweb13 (7.6.8) TWICE, because the
        # list is DIRECTION-DEPENDENT: a request rule is offered 7 actions, a
        # response rule 9 -- the two extra being the erase pair, which is the
        # admin guide's own headline example (stripping ``Server:`` and
        # ``X-Powered-By`` from responses). The union lives here and
        # ``_direction_errors`` subtracts the pair for request rules, because
        # a flat union would let a request rule claim an action the box
        # refuses, and a request-only list would delete erase signatures.
        # The set this replaced was carried from the shared SDK action list:
        # it had the erase pair but was missing ``client-id-block-period``,
        # ``deny_no_log`` and ``redirect``.
        _f("action", "Action", "enum",
           ["alert", "alert_deny", "alert_erase", "block-period",
            "client-id-block-period", "deny_no_log", "only_erase", "redirect",
            "send_http_response"]),
        _f("block-period", "Block Period (s)"),
        # ``Info`` is the TOKEN; "Informative" is the device's own description
        # of it, which is what the admin guide prints. Storing the description
        # produces a payload the box rejects.
        _f("severity", "Severity", "enum", ["Info", "Low", "Medium", "High"]),
        _f("threat-weight", "Threat Weight", "enum",
           ["low", "informational", "moderate", "substantial", "severe", "critical"]),
        _f("trigger", "Trigger Policy"),
    ],
    # Custom Signature — one AND-ed condition. WIRE-CONFIRMED 2026-08-27 by
    # reading ``config waf custom-protection-rule / config meet-condition /
    # set ?`` on fortiweb13 (7.6.8). The previous shape came from the admin
    # guide's condition DIALOG and four of its five keys were wrong: the
    # operator tokens were spelled out, ``expression`` was mislabelled as a
    # regular expression when it is the operand for EVERY operator, and a
    # single ``target`` hid that the box splits the
    # target by DIRECTION. A REST write of the old shape answers -651
    # "Invalid input value." (reproduced), so the type was authorable and
    # unpushable — the worst of both.
    "custom_signature_condition_item": [
        _f("operator", "Match Operator", "enum",
           ["EQ", "NE", "GT", "LT", "RE"]),
        _f("case-sensitive", "Case Sensitive", "toggle"),
        # The ONLY key the box marks mandatory (``*expression``); ``end``
        # without it answers "attribute 'expression' must be set".
        _f("expression", "Expression"),
        # Two fields, not one, and which applies is decided by the PARENT
        # rule's Direction. Collapsing them into one field is how a response
        # rule ends up carrying a request-only target that never matches.
        _f("request-target", "Targets (Direction = request)", "enum",
           ["ARGS_NAMES", "ARGS_VALUE", "HTTP_METHOD", "REQUEST_BODY",
            "REQUEST_COOKIES", "REQUEST_COOKIES_NAMES", "REQUEST_FILENAME",
            "REQUEST_HEADERS", "REQUEST_HEADERS_NAMES", "REQUEST_RAW_BODY",
            "REQUEST_RAW_URI", "REQUEST_URI"]),
        _f("response-target", "Targets (Direction = response)", "enum",
           ["RESPONSE_BODY", "RESPONSE_HEADER"]),
        # Not offered by ``set ?`` but present on every row the box returns
        # (``threshold: 0``), and meaningful for the numeric operators GT/LT.
        # Kept because a field the device stores is a field an operator can be
        # asked about; dropping it would silently pin every condition to 0.
        _f("threshold", "Threshold (GT/LT)"),
    ],
    "custom_signature_group_item": [
        _f("name", "Name"),
        _f("max-alert-interval", "Max Alert Interval"),
        _f("custom-protection-rule", "Member Signature"),
    ],
    "signature_class_action": [
        _f("main_class_id", "Main Class ID"),
        _f("action", "Action", "enum",
           ["alert", "block", "alert_deny", "deny_no_log", "period_block"]),
        _f("severity", "Severity", "enum", ["Informative", "Low", "Medium", "High"]),
    ],
}


# exc_type → engine kind, where the names differ (the class-action override
# edits a row of the signature set's main_class_list).
_KIND_ALIAS = {"signature_class_action": "signature_class_item"}

# Required payload fields per type — the FortiWeb-base discipline: a carve-out
# missing its match key is garbage the box either rejects or (worse) applies
# too broadly. Enforced in the save endpoint + marked * in the form.
REQUIRED_FIELDS: dict[str, list[str]] = {
    "signature_filter_item": ["signature_id", "match-target"],
    "signature_disable_item": ["signature_id"],
    "signature_alert_only_item": ["signature_id"],
    "signature_subclass_disable_item": ["sub_class_id"],
    # A custom signature with no direction and no action is not a narrower
    # signature — the box stores it and it never fires, which reads on the
    # page as "deployed".
    "custom_signature_item": ["name", "type", "action"],
    # ``expression`` is the one key the FIRMWARE refuses to leave empty
    # ("attribute 'expression' must be set"). ``operator`` stays required
    # here because a condition with an expression and no operator matches
    # EVERY request the target appears in -- the widest possible rule wearing
    # the name of a specific one -- but ``target`` cannot be: the box has no
    # field by that name, it has request-target and response-target and only
    # one of them applies to any given rule.
    "custom_signature_condition_item": ["operator", "expression"],
    "custom_signature_group_item": ["name"],
    "signature_class_action": ["main_class_id", "action"],
    "http_constraint_exception_item": ["request-type", "request-file"],
    # 'allow-request' is the allow list itself. FortiWeb accepts a row without
    # one, stores it, and allows nothing — the request stays blocked and the
    # exception looks applied. A carve-out that cannot do its job is not a
    # narrower carve-out, it is a lie in the config.
    "allow_method_exception_item": ["request-type", "request-file",
                                    "allow-request"],
    "geo_ip_exception_member_item": ["ip"],
    "syntax_exception_item": ["match-target", "operator"],
    "bot_exception_element_item": ["match-target", "operator"],
    "http_header_security_exception_item": ["request-url-type", "request-url-pattern"],
    "cookie_security_exception_item": ["cookie-name"],
    "url_enc_exc_item": ["url-type", "url-pattern"],
    "link_cloak_exc_item": ["url-type", "url-pattern"],
    "file_exception_item": ["file-name"],
}

# Which operations FortiWeb actually accepts for each element type.
#
# The admin guide fixes this PER TARGET (signature exceptions, doc 141292):
# an HTTP Method is include/exclude, a Client IP is equal/not-equal, and every
# string-ish target is string-match/regexp-match. SATOM offered the UNION of
# all six for every element type, so ``HOST`` + ``INCLUDE`` was authorable and
# savable — a row the box either rejects outright or, worse, stores and never
# matches, which looks on the page exactly like a working carve-out.
#
# Deliberately NOT exhaustive: a target absent from a type's map is left
# unconstrained. A wrong entry here makes a legitimate carve-out unauthorable,
# which is a worse failure than the one being fixed, so only the mappings the
# guide states outright are encoded.
#: Enum fields whose value is a SPACE-SEPARATED LIST, not one token.
#: The device's GUI calls this "Available Target / Selected Target" and stores
#: exactly what you send: ``"REQUEST_URI REQUEST_BODY "``, trailing space and
#: all (read back off fortiweb13). Validating such a field as a single token
#: rejects every multi-target condition -- which is the normal case, not the
#: exotic one.
SPACE_LIST_FIELDS: frozenset[str] = frozenset({"request-target", "response-target"})

#: Actions the box offers ONLY to a response-direction custom signature.
#: Verified by asking ``set action ?`` under both directions on fortiweb13.
RESPONSE_ONLY_ACTIONS: frozenset[str] = frozenset({"alert_erase", "only_erase"})


OPERATORS_BY_TARGET: dict[str, dict[str, list[str]]] = {
    "signature_filter_item": {
        "HTTP_METHOD": ["INCLUDE", "EXCLUDE"],
        "CLIENT_IP": ["EQ", "NE"],
        "HOST": ["STRING_MATCH", "REGEXP_MATCH"],
        "URI": ["STRING_MATCH", "REGEXP_MATCH"],
        "FULL_URL": ["STRING_MATCH", "REGEXP_MATCH"],
        "PARAMETER": ["STRING_MATCH", "REGEXP_MATCH"],
        "COOKIE": ["STRING_MATCH", "REGEXP_MATCH"],
        "HTTP_HEADER": ["STRING_MATCH", "REGEXP_MATCH"],
        "JSON_ELEMENTS": ["STRING_MATCH", "REGEXP_MATCH"],
    },
    "syntax_exception_item": {
        "HOST": ["STRING_MATCH", "REGEXP_MATCH"],
        "URI": ["STRING_MATCH", "REGEXP_MATCH"],
        "FULL-URL": ["STRING_MATCH", "REGEXP_MATCH"],
        "PARAMETER": ["STRING_MATCH", "REGEXP_MATCH"],
        "COOKIE": ["STRING_MATCH", "REGEXP_MATCH"],
    },
    # bot_exception_element_item is INTENTIONALLY absent. Its element types are
    # human labels ("Client IP", "Host") and its ``operator`` field carries no
    # enum in this catalog at all, so there is no verified token set to gate
    # against. The live appliance's exception-policy subtable is empty, so the
    # tokens could not be read off the wire either. Guessing here would forbid
    # working input on the strength of an assumption.
}


def operators_for(exc_type: str, match_target: str) -> list[str]:
    """Operations valid for *match_target*, or [] when unconstrained.

    [] means "this catalog does not know", never "none are valid" — callers
    must treat it as pass-through.
    """
    return list((OPERATORS_BY_TARGET.get(exc_type) or {}).get(
        (match_target or "").strip(), []))


# Shapes carried from the admin guide that could NOT be confirmed against a
# device, because every matching subtable on the live appliance was empty.
# Recorded so a later session fixes the shape instead of re-deriving that it
# was never checked. See docs/safeguards.md.
UNVERIFIED_SHAPES: dict[str, str] = {
    "bot_exception_element_item":
        "waf/exception-policy element-list unreadable on the FortiWeb it was tried on; the "
        "human-label element types ('Client IP') and the free-text operator "
        "are unconfirmed and are therefore left ungated.",
}


# Exception types that were persisted under a key this catalog never defined.
# ``type_for()`` returned None for these, so they rendered with no label and
# skipped validation entirely on the way in. Mapped rather than deleted: the
# row is a real carve-out somebody authored.
TYPE_ALIASES: dict[str, str] = {
    "disabled_signature_item": "signature_disable_item",
    # Was a THIRD name for the custom-signature condition, carrying only the
    # match-target/operator/value fragment — no Match Operator, no Threshold,
    # no Selected Target. It held zero rows on the live database, so it is
    # aliased away rather than kept alongside the real shape: two catalog
    # entries for one device object is how a form ends up posting to the
    # endpoint nobody maintained.
    "signature_group_rule_condition": "custom_signature_condition_item",
}


# Light format validators (key → (regex, message)). Only formats FortiWeb is
# strict about; anything else stays free so nothing becomes un-authorable.
_FORMAT_RULES: dict[str, tuple[str, str]] = {
    "signature_id": (r"^\d{9,10}$", "Signature ID is the 9-digit id (e.g. 010000001)"),
    "sub_class_id": (r"^\d{9,10}$", "Sub-Class ID is the 9-digit id"),
    "main_class_id": (r"^\d{9,10}$", "Main Class ID is the 9-digit id (e.g. 010000000)"),
    "request-file": (r"^/", "URL patterns must start with /"),
    "url-pattern": (r"^/", "URL patterns must start with /"),
    "request-url-pattern": (r"^/", "Request URL must start with /"),
}


def validate_payload(exc_type: str, payload: dict) -> list[str]:
    """FortiWeb-base validation: required fields present + strict formats OK.
    Returns a list of human-readable errors (empty = valid)."""
    import re as _re
    errors = []
    payload = payload or {}
    for key in REQUIRED_FIELDS.get(exc_type, []):
        if payload.get(key) in (None, "", []):
            errors.append("'%s' is required for this carve-out type" % key)
    for key, (rx, msg) in _FORMAT_RULES.items():
        val = payload.get(key)
        if val not in (None, "", []) and not _re.match(rx, str(val)):
            errors.append(msg)
    errors.extend(_operator_errors(exc_type, payload))
    errors.extend(_enum_errors(exc_type, payload))
    errors.extend(_direction_errors(exc_type, payload))
    return errors


def validate_for_wire(exc_type: str, payload: dict) -> list[str]:
    """The subset of :func:`validate_payload` a WRITE may enforce, and why.

    ``validate_payload`` also checks required fields and id formats. Those are
    good rules for the authoring form and BAD rules for the write path: they
    are this catalogue's judgement, not the device's, so every carve-out
    authored before a rule existed would stop deploying the day the rule
    landed -- silently converting stored, working configuration into an error
    on a push to a second appliance.

    What is enforced here is only what the appliance itself was OBSERVED to
    refuse: a token outside an enum the device enumerates (``-651 Invalid
    input value.``, reproduced on fortiweb13 7.6.8) and an erase action on a
    request-direction rule (not offered by ``set action ?`` under that
    direction). Both can only ever subtract values the box already rejects, so
    turning them on cannot break a write that works today.
    """
    return (_enum_errors(exc_type, payload)
            + _direction_errors(exc_type, payload))


def _enum_errors(exc_type: str, payload: dict) -> list[str]:
    """Reject a value the device's own enum does not contain.

    Until 2026-08-27 an out-of-enum value travelled all the way to the
    appliance and came back as ``-651 Invalid input value.`` -- an opaque
    firmware code for something this catalogue already knew was wrong. Worse,
    the enum was consulted only to RENDER the ``<select>``: anything that
    reached the write path another way (a deploy of a row authored before a
    token changed, an API caller, a restored version) was never checked at
    all.

    Only fields that declare a non-empty option list gate. Types this
    catalogue models loosely -- and free-text/datasource fields such as
    ``trigger`` -- keep passing, so this may only ever subtract combinations
    the device itself refuses.
    """
    errors = []
    for spec in FIELD_SPECS.get(canonical_type(exc_type), []):
        opts = spec.get("options") or []
        if not opts:
            continue
        val = payload.get(spec["key"])
        if val in (None, "", []):
            continue
        allowed = [str(o) for o in opts]
        if spec["key"] in SPACE_LIST_FIELDS:
            # Every token must be known; the device stores the list verbatim,
            # so one bad token poisons a condition that otherwise looks fine.
            bad = [tok for tok in str(val).split() if tok not in allowed]
            for tok in bad:
                errors.append("'%s' is not a valid %s (the device accepts: %s)"
                              % (tok, spec.get("label", spec["key"]), ", ".join(allowed)))
            continue
        if str(val).strip() in allowed:
            continue
        errors.append("'%s' is not a valid %s (the device accepts: %s)"
                      % (val, spec.get("label", spec["key"]), ", ".join(allowed)))
    return errors


def _direction_errors(exc_type: str, payload: dict) -> list[str]:
    """Refuse an action the chosen Direction is not offered.

    ``alert_erase``/``only_erase`` exist only for a RESPONSE rule -- erasing
    something out of a request the server has not answered yet is not a thing
    the box models. A request rule carrying one is stored by nothing and
    refused by the firmware, so the carve-out reads as deployed and never
    fires.
    """
    if canonical_type(exc_type) != "custom_signature_item":
        return []
    action = str(payload.get("action") or "").strip()
    if action in RESPONSE_ONLY_ACTIONS and \
            str(payload.get("type") or "").strip() != "response":
        return ["'%s' is only available when Direction is 'response'" % action]
    return []


def _operator_errors(exc_type: str, payload: dict) -> list[str]:
    """Reject an operation the chosen element type cannot use.

    Silence is the whole problem being fixed here: FortiWeb does not always
    refuse ``HOST`` + ``INCLUDE``. When it stores such a row the exception page
    shows a carve-out, the operator believes the traffic is excused, and the
    request keeps being blocked (or keeps being let through) for reasons that
    live nowhere in the UI.

    Unknown type or unknown target => no error. This gate may only ever
    subtract combinations the admin guide rules out, never add requirements.
    """
    allowed = operators_for(exc_type, str(payload.get("match-target") or ""))
    if not allowed:
        return []
    op = str(payload.get("operator") or "").strip()
    if not op or op in allowed:
        return []
    return ["'%s' is not a valid Operation for element type '%s' "
            "(FortiWeb accepts: %s)"
            % (op, payload.get("match-target"), ", ".join(allowed))]


def fields_for(exc_type: str) -> list[dict]:
    """Field descriptors for a type — derived from the SAME curated WAF engine
    the object editor uses (labels, device enum tokens with GUI display labels,
    toggles, regex affordance, and the FortiWeb ``show_when`` gating that shows
    only the inputs relevant to the chosen Element Type — so the operator can't
    author contradictory garbage). Falls back to the static seed for any type
    the engine doesn't model."""
    from .fortiweb_field_schema import KIND_SPECS, descriptor, kind_keys

    exc_type = canonical_type(exc_type)
    kind = _KIND_ALIAS.get(exc_type, exc_type)
    required = set(REQUIRED_FIELDS.get(exc_type, ()))
    seed = {f["key"]: f for f in FIELD_SPECS.get(exc_type, [])}
    if kind in KIND_SPECS:
        out = []
        for key in kind_keys(kind):
            if key == "id":
                continue
            d = descriptor(kind, key, "", {})
            # A curated seed enum fills a key the generated catalog left as
            # free text (``http-method``); the engine wins everywhere else.
            s = seed.get(key)
            if d.get("widget") == "text" and s and s.get("widget") == "enum":
                d["widget"] = "enum"
                d["options"] = list(s["options"])
                if s.get("option_labels"):
                    d["option_labels"] = dict(s["option_labels"])
            d["required"] = key in required
            if key in FIELD_HINTS:
                d["hint"] = FIELD_HINTS[key]
            out.append(d)
        if out:
            return out
    flat = []
    for f in FIELD_SPECS.get(exc_type, []):
        f = dict(f)
        f["required"] = f["key"] in required
        if f["key"] in FIELD_HINTS:
            f["hint"] = FIELD_HINTS[f["key"]]
        flat.append(f)
    return flat


# --------------------------------------------------------------------------- #
#  Per-type guidance: what it does + how the DEVICE reacts once injected.       #
#  Shown in the authoring form so the operator understands the blast radius.    #
# --------------------------------------------------------------------------- #
TYPE_HELP: dict[str, dict] = {
    "signature_filter_item": {
        "what": "Exempts ONE signature id from matching when the chosen request element matches your value — the FortiWeb 'Signature Details → Exception' tab.",
        "backend": "After inject, requests where the element matches skip that signature only; every other signature still applies. Max 128 exceptions per signature.",
        "base": "Use this instead of disabling a signature: the signature stays active for the rest of the site.",
    },
    "signature_disable_item": {
        "what": "Turns one signature id fully OFF in the signature set.",
        "backend": "The device stops evaluating that signature for EVERY policy that binds this set — traffic matching the attack pattern passes uninspected.",
        "base": "Prefer a per-element Signature Exception; disable only when the signature is a confirmed false positive everywhere.",
    },
    "signature_alert_only_item": {
        "what": "Keeps one signature detecting but downgrades its action to Alert.",
        "backend": "Matching requests are LOGGED but never blocked — the attack reaches the back-end.",
        "base": "Good as a staging step before re-enabling blocking.",
    },
    "signature_subclass_disable_item": {
        "what": "Disables a whole signature SUB-CLASS (hundreds of signatures).",
        "backend": "The device skips the entire sub-class for every bound policy — a wide hole.",
        "base": "Almost always too broad; prefer per-signature carve-outs.",
    },
    "signature_class_action": {
        "what": "Overrides the ACTION/severity of a signature main class (e.g. all SQL Injection).",
        "backend": "Every signature in the class fires with your action: Alert = log only, Alert & Deny = block + log, Period Block = block the client IP for the block period.",
        "base": "Pushed as an UPDATE to the existing class row on the signature set.",
    },
    "http_constraint_exception_item": {
        "what": "Exempts a host/URL from selected HTTP protocol constraint checks.",
        "backend": "Requests matching host+URL skip only the constraints you toggle on; the rest keep enforcing.",
        "base": "Pattern must start with /. With Type=Regular Expression, prove it in the regex calculator first.",
    },
    "allow_method_exception_item": {
        "what": "Allows extra HTTP methods on specific hosts/URLs beyond the policy's allow-list.",
        "backend": "Matching requests may use the extra methods; others still get the policy's method action (usually Alert & Deny).",
        "base": "Methods are space-separated device tokens: get post put delete …",
    },
    "geo_ip_exception_member_item": {
        "what": "Lets specific IPs/ranges through a Geo IP country block.",
        "backend": "Those sources bypass the geo block entirely for bound policies; everyone else in the blocked country is still denied (Alert & Deny / Period Block).",
        "base": "One IP or range per entry.",
    },
    "syntax_exception_item": {
        "what": "Exempts an element from SQL/XSS syntax-based detection for one attack type.",
        "backend": "The parser skips that attack-type evaluation when the element matches; other attack types keep firing.",
        "base": "Pick the NARROWEST attack type that false-positives — never blanket all of them.",
    },
    "bot_exception_element_item": {
        "what": "Excludes matching traffic from Bot Mitigation checks.",
        "backend": "Matching requests skip bot biometrics/thresholds/known-bot checks for bound policies.",
        "base": "Typical use: health checks, monitoring probes, internal automation IPs.",
    },
    "http_header_security_exception_item": {
        "what": "Skips HTTP header-security insertion for matching client IP / URL.",
        "backend": "Responses to matching requests are served WITHOUT the injected security headers.",
        "base": "URL must start with /; regex type available.",
    },
    "cookie_security_exception_item": {
        "what": "Exempts one cookie (by name/domain/path) from cookie security.",
        "backend": "That cookie is not signed/encrypted/enforced; all other cookies stay protected.",
        "base": "Needed for third-party cookies the back-end must read raw.",
    },
    "url_enc_exc_item": {
        "what": "Excludes URLs from URL Encryption.",
        "backend": "Matching URLs are served in clear (not encrypted) while the rest of the app keeps encrypted links.",
        "base": "Required for URLs consumed by external systems / deep links.",
    },
    "link_cloak_exc_item": {
        "what": "Excludes URLs from Link Cloaking.",
        "backend": "Matching links are not rewritten/cloaked in responses.",
        "base": "Same pattern rules as URL Encryption.",
    },
    "file_exception_item": {
        "what": "Allows a specific file (name + MD5) past File Security / AV scanning.",
        "backend": "Uploads matching name+hash bypass file-type and AV checks; anything else is still scanned.",
        "base": "Always pin the MD5 — a name-only exception is a hole.",
    },
    "custom_signature_condition_item": {
        "what": "A meet-condition row of a CUSTOM signature rule.",
        "backend": "The custom rule fires only when its conditions match (per the rule's logic); its action then applies.",
        "base": "Operators: RE (regex), GT/LT (numeric), EQ/NE.",
    },
}


def help_for(exc_type: str) -> dict:
    return TYPE_HELP.get(exc_type, {})


# --------------------------------------------------------------------------- #
#  Store (CRUD + junction + alignment + purge)                                  #
# --------------------------------------------------------------------------- #
def list_exceptions(appliance_id: int, category: str | None = None) -> list[WppException]:
    q = WppException.query.filter_by(appliance_id=appliance_id)
    if category:
        q = q.filter_by(category=category)
    return q.order_by(WppException.wpp_mkey, WppException.id).all()


def _appliance(appliance_id):
    if not appliance_id:
        return None
    from ..models import Appliance
    return db.session.get(Appliance, appliance_id)


def get(exc_id: int) -> WppException | None:
    return db.session.get(WppException, exc_id)


def _set_policies(exc: WppException, policies: list[str]) -> None:
    """Reconcile the policy bindings INCREMENTALLY (add/remove the delta).

    Replacing the whole collection would make SQLAlchemy insert the new rows
    before deleting the old ones — and with the (exception_id, server_policy)
    UNIQUE constraint that fails when a name is kept across the change. Diffing
    keeps unchanged rows untouched, so only true adds/removes hit the DB.
    """
    wanted = {p.strip() for p in (policies or []) if p and p.strip()}
    existing = {p.server_policy: p for p in list(exc.policies)}
    for name, row in existing.items():
        if name not in wanted:
            exc.policies.remove(row)          # delete-orphan → DELETE on flush
    for name in sorted(wanted):
        if name not in existing:
            exc.policies.append(WppExceptionPolicy(server_policy=name))


def add(appliance_id: int, *, wpp_mkey: str, exc_type: str, payload: dict,
        name: str = "", reason: str = "", author: str = "",
        policies: list[str] | None = None, category: str | None = None,
        library_uid: str | None = None, lineage: str | None = None,
        version_action: str | None = None,
        version_note: str = "", stamp: dict | None = None) -> WppException:
    exc = WppException(
        appliance_id=appliance_id, wpp_mkey=wpp_mkey or "",
        exc_type=exc_type, category=category or category_for(exc_type),
        name=name or "", payload=json.dumps(payload or {}),
        reason=reason or "", author=author or "",
        library_uid=library_uid or None, lineage=lineage or None,
    )
    from . import exception_review
    if exception_review.lets_through(exc_type):
        exc.review_on = exception_review.default_date()
    # ``stamp`` is passed by a COPY (placement), which keeps the source build
    # its payload was written against; anything else was authored here.
    from . import exception_compat as _compat
    _compat.apply_stamp(exc, stamp if stamp is not None
                        else _compat.stamp_for(_appliance(appliance_id)))
    _set_policies(exc, policies or [])
    db.session.add(exc)
    # Flush BEFORE versioning so the version row carries a real exception_id.
    # Recording after the commit would need a second commit; recording before
    # the flush would freeze exception_id=None into history and break the
    # "which placement was this?" link for every created row.
    db.session.flush()
    from . import exception_versions as _v
    _v.record(exc, action=version_action or _v.ACT_CREATE, author=author,
              note=version_note, force=True)
    db.session.commit()
    return exc


def update(exc_id: int, *, wpp_mkey: str | None = None, payload: dict | None = None,
           name: str | None = None, reason: str | None = None,
           enabled: bool | None = None, policies: list[str] | None = None,
           author: str = "", note: str = "") -> WppException | None:
    exc = get(exc_id)
    if exc is None:
        return None
    if wpp_mkey is not None:
        exc.wpp_mkey = wpp_mkey
        # Re-pointing the carve-out at a profile resolves a lifecycle-stale flag
        # (the operator has made a decision — the record is current again).
        if getattr(exc, "stale", False):
            exc.stale = False
            exc.stale_reason = ""
    if payload is not None:
        new_payload = json.dumps(payload or {})
        if new_payload != exc.payload:
            # An edited payload was written against this appliance's build
            # now, whatever build the previous body came from.
            from . import exception_compat as _compat
            _compat.apply_stamp(exc, _compat.stamp_for(_appliance(exc.appliance_id)))
        exc.payload = new_payload
    if name is not None:
        exc.name = name
    if reason is not None:
        exc.reason = reason
    if enabled is not None:
        exc.enabled = bool(enabled)
    if policies is not None:
        _set_policies(exc, policies)
    # Versioning is unconditional and IDEMPOTENT: record() writes nothing when
    # the content hash is unchanged. Asking "did anything change?" here would
    # be a second author for that comparison, and the two would drift.
    from . import exception_versions as _v
    _v.record(exc, action=_v.ACT_UPDATE, author=author, note=note)
    db.session.commit()
    return exc


def delete(exc_id: int, *, author: str = "", note: str = "") -> bool:
    exc = get(exc_id)
    if exc is None:
        return False
    from . import exception_versions as _v
    # Record the loss BEFORE the delete: after it, policy_names is empty and
    # the body written to history would claim the carve-out was bound to
    # nothing, which is the one detail a restore most needs.
    _v.record_delete(exc, author=author, note=note)
    db.session.delete(exc)
    db.session.commit()
    return True


def delete_for_policy(appliance_id: int, server_policy: str,
                      category: str | None = None) -> int:
    """Clean-migration purge: unbind *server_policy* from every carve-out and
    delete any carve-out left with no policies. Returns the deleted count."""
    from . import exception_versions as _v
    deleted = 0
    for exc in list_exceptions(appliance_id, category):
        names = set(exc.policy_names)
        if server_policy not in names:
            continue
        names.discard(server_policy)
        if names:
            _set_policies(exc, sorted(names))
            _v.record(exc, action=_v.ACT_UPDATE,
                      note='unbound from server policy "%s"' % server_policy)
        else:
            _v.record_delete(exc, note=(
                'last server policy "%s" removed' % server_policy))
            db.session.delete(exc)
            deleted += 1
    db.session.commit()
    return deleted


def mark_stale_for_policy(appliance_id: int, server_policy: str,
                          new_wpp: str = "", reason: str = "") -> int:
    """Lifecycle hook (rule 1): the device-side WPP of *server_policy* changed.

    Flags every carve-out bound to that policy whose recorded ``wpp_mkey`` no
    longer matches the policy's new profile. Nothing is deleted — the operator
    decides on the Exceptions page whether each record migrates to the new
    profile or dies. Returns the number of records flagged."""
    n = 0
    for exc in list_exceptions(appliance_id):
        if server_policy not in exc.policy_names:
            continue
        if exc.wpp_mkey and new_wpp and exc.wpp_mkey == new_wpp:
            continue                       # already points at the new profile
        if getattr(exc, "stale", False):
            continue
        exc.stale = True
        exc.stale_reason = reason or (
            'Server Policy "%s" was re-bound to WPP "%s" — this carve-out still '
            'points at "%s".' % (server_policy, new_wpp or "?", exc.wpp_mkey or "?"))
        n += 1
    if n:
        db.session.commit()
    return n


def retarget_for_policy(appliance_id: int, server_policy: str,
                        old_wpp: str, new_wpp: str) -> int:
    """Move every carve-out bound to *server_policy* from *old_wpp* to
    *new_wpp* (the guided clone+rebind flow) and clear any stale flag.
    Returns the number of records moved."""
    n = 0
    for exc in list_exceptions(appliance_id):
        if server_policy not in exc.policy_names:
            continue
        if old_wpp and exc.wpp_mkey and exc.wpp_mkey != old_wpp:
            continue
        if exc.wpp_mkey == new_wpp and not getattr(exc, "stale", False):
            continue
        exc.wpp_mkey = new_wpp
        exc.stale = False
        exc.stale_reason = ""
        n += 1
    if n:
        db.session.commit()
    return n


def alignment(appliance_id: int, bindings: dict[str, str]) -> dict[str, Any]:
    """Join authored carve-outs with the device's live ``policy → wpp`` bindings.

    Returns ``{per_policy: {policy: [exc, …]}, stale: [exc, …]}`` — *stale* =
    carve-outs whose (policy, wpp) no longer matches a live binding (policy
    renamed/removed, or its bound WPP swapped)."""
    per_policy: dict[str, list] = {p: [] for p in bindings}
    stale: list = []
    for exc in list_exceptions(appliance_id):
        matched = False
        for pol in exc.policy_names:
            live_wpp = bindings.get(pol)
            if live_wpp is not None and (not exc.wpp_mkey or live_wpp == exc.wpp_mkey):
                per_policy.setdefault(pol, []).append(exc)
                matched = True
        if not matched:
            stale.append(exc)
    return {"per_policy": per_policy, "stale": stale}


__all__ = [
    "CAT_EXCEPTION", "CAT_SIGNATURE", "SIG_FILTER_MAX",
    "EXCEPTION_TYPES", "SIGNATURE_TYPES",
    "CATALOG", "catalog", "type_for", "category_for", "groups", "fields_for",
    "validate_payload", "help_for", "TYPE_HELP", "template_lock_error",
    "FIELD_SPECS", "list_exceptions", "get", "add", "update", "delete",
    "delete_for_policy", "mark_stale_for_policy", "retarget_for_policy",
    "alignment",
]
