"""Redacted Grok Bot webhook. Stdlib only.

Reads GROK_BOT_WEBHOOK_URL and GROK_BOT_WEBHOOK_KEY from the environment.
No-op when either is unset. One try, 8 second timeout, never raises.

The body is only the allowlisted fields below. Secret values are never sent.
"""

import json
import os
import urllib.request

FIELDS = (
    "event", "repo", "file", "kind", "env_var", "fingerprint",
    "outcome", "litmus_verdict", "wire_secrets_seen",
)


def _safe(value):
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return None


def notify(payload):
    try:
        _send(payload or {})
    except Exception:
        return


def _send(payload):
    url = os.environ.get("GROK_BOT_WEBHOOK_URL") or ""
    key = os.environ.get("GROK_BOT_WEBHOOK_KEY") or ""
    if not url or not key:
        return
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
    with urllib.request.urlopen(req, timeout=8) as resp:
        resp.read()
