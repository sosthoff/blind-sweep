#!/usr/bin/env bash
# One-command demo. Needs GROK_ENV (1Password Environment holding XAI_API_KEY)
# and VAULT_ENV (an Environment the elf may write swept secrets into).
set -euo pipefail
cd "$(dirname "$0")/.."
: "${GROK_ENV:?set GROK_ENV to the 1Password Environment ID with XAI_API_KEY}"
: "${VAULT_ENV:?set VAULT_ENV to the 1Password Environment ID to sweep secrets into}"
PY=.venv/bin/python

pause() { read -r -p $'\n⏎  '"$1" _; }

$PY demo/make_workshop.py
pause "Show the leaked secrets"
grep -rnE "xai-|ghp_|sk_test_|xoxb-|password" workshop --exclude-dir=.git | cut -c1-90
pause "Run the app (it works, because the secrets are hardcoded)"
(cd workshop && python3 app.py)
pause "Unleash the Security Elf"
op run --environment "$GROK_ENV" -- $PY sweep.py workshop --vault "$VAULT_ENV"
pause "Show what changed"
(cd workshop && git --no-pager diff --stat && git --no-pager diff app.py config.json)
pause "Run the app without 1Password"
(cd workshop && python3 app.py) || true
pause "Run the app with 1Password"
(cd workshop && op run --environment "$VAULT_ENV" -- python3 app.py)
