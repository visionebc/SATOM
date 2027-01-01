"""Tell people about a condition when it begins, and never again until it has
ended and begins anew. One small record per family of conditions in the settings
table; the pages show what is open at any time."""
from __future__ import annotations

import json
import logging
from datetime import datetime

from ..models import AppSetting

logger = logging.getLogger(__name__)


def tell(family: str, conditions: dict, *, mail: bool = True) -> list[str]:
    """``conditions`` = everything that is true now: ``{key: (title, body,
    link, product)}``. Tells the administrators about the keys that were not
    there last time, forgets the ones that ended, returns the new keys."""
    from . import alerts, notifications
    name = "told." + family
    try:
        before = json.loads(AppSetting.get(name, "") or "{}")
    except ValueError:
        before = {}
    fresh = [k for k in conditions if k not in before]
    if not fresh and set(before) == set(conditions):
        return []
    now = datetime.utcnow().isoformat(timespec="seconds")
    # Stored first: a mail server that hangs must not make the next run repeat it.
    AppSetting.set(name, json.dumps({k: before.get(k) or now for k in conditions}))
    admins = alerts._admin_ids()
    for key in fresh:
        title, body, link, product = conditions[key]
        notifications.push_many(admins, title, kind="warning", body=body, link=link,
                                product=product or None)
    if fresh and mail and alerts.is_enabled() and alerts.recipients():
        from . import email_service
        lines = ["%s\n%s" % conditions[k][:2] for k in fresh]
        out = email_service.send_email(
            alerts.recipients(), "[SATOM] " + (conditions[fresh[0]][0] if len(fresh) == 1
                                               else "%d new notices" % len(fresh)), "\n\n".join(lines))
        if not (out or {}).get("ok"):
            logger.warning("notice not sent by e-mail: %s", (out or {}).get("detail"))
    return fresh
