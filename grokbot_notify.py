"""Redacted Grok Bot webhook. Stdlib only.

Reads GROK_BOT_WEBHOOK_URL and GROK_BOT_WEBHOOK_KEY from the environment.
No-op when either is unset. Short timeout, never raises.

The body is only the allowlisted fields below. Secret values are never sent.
"""

import json
import os
import threading
import urllib.request

FIELDS = (
    "event", "repo", "file", "kind", "env_var", "fingerprint",
    "outcome", "litmus_verdict", "wire_secrets_seen",
)


def _safe(value):
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return None


def is_configured():
    return bool((os.environ.get("GROK_BOT_WEBHOOK_URL") or "") and (os.environ.get("GROK_BOT_WEBHOOK_KEY") or ""))


def notify(payload):
    try:
        return _send(payload or {})
    except Exception:
        return False


def notify_async(payload):
    """Fire the redacted webhook on a daemon thread so slow endpoints never stall a sweep."""
    data = dict(payload or {})
    configured = is_configured()
    event = _safe(data.get("event")) or ""
    if configured:
        threading.Thread(target=notify, args=(data,), daemon=True).start()
    return {"event": event, "configured": configured, "sent": configured}


def _send(payload):
    url = os.environ.get("GROK_BOT_WEBHOOK_URL") or ""
    key = os.environ.get("GROK_BOT_WEBHOOK_KEY") or ""
    if not url or not key:
        return False
    body = {field: _safe(payload.get(field)) for field in FIELDS}
    data = json.dumps(body).encode()
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + key,
            "X-Automation-Key": key,
        },
    )
    with urllib.request.urlopen(req, timeout=4) as resp:
        resp.read()
    return True
