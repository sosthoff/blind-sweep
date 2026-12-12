#!/usr/bin/env bash
# Guided demo: Sweep -> Rotate -> Guard. Press Enter to advance each step.
# Needs GROK_ENV (1Password Environment with XAI_API_KEY) and VAULT_ENV (Environment the elf writes to).
set -euo pipefail
cd "$(dirname "$0")/.."
: "${GROK_ENV:?set GROK_ENV to the 1Password Environment ID with XAI_API_KEY}"
: "${VAULT_ENV:?set VAULT_ENV to the 1Password Environment ID to sweep secrets into}"
PY=.venv/bin/python
B=$'\033[1m'; O=$'\033[0m'

pause() { read -r -p $'\n'"${B}⏎  $1${O}" _; echo; }
check_key() { curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $1" localhost:8765/check; }

# Fake provider in the background for rotation
if ! curl -s localhost:8765/status >/dev/null 2>&1; then
  $PY demo/keyservice.py >/tmp/blind-sweep-keyservice.log 2>&1 &
  trap 'kill %1 2>/dev/null || true' EXIT
  sleep 1
fi

$PY demo/make_workshop.py
LEAKED=$(grep -o 'xai-[A-Za-z0-9]*' workshop/app.py)

pause "1/7  The leaky workshop repo"
grep -rnE "xai-|ghp_|sk_test_|xoxb-|AKIA|password" workshop --exclude-dir=.git | grep -v startswith |
  sed -E 's/(xai-|ghp_|sk_test_|xoxb-|AKIA)[A-Za-z0-9-]+/\1**********/; s/(Reindeer-)[A-Za-z0-9]+/\1**********/' | cut -c1-95
echo "6 live secrets across app.py, deploy.py, config.json, .env, and .cursor/mcp.json."

pause "2/7  The app works, and so does the leaked key at the provider"
(cd workshop && python3 app.py)
echo "Leaked xAI key at North Pole Cloud: HTTP $(check_key "$LEAKED")  (200 = anyone can use it)"

pause "3/7  🧝 Unleash the Security Elf (Grok only ever sees redacted findings)"
op run --environment "$GROK_ENV" -- $PY sweep.py workshop --vault "$VAULT_ENV"

pause "4/7  Proof: the leaked key is dead, the app runs from 1Password"
echo "Leaked xAI key at North Pole Cloud: HTTP $(check_key "$LEAKED")  (401 = revoked)"
echo "Without 1Password:"; (cd workshop && python3 app.py) || true
echo "With op run:";       (cd workshop && op run --environment "$VAULT_ENV" -- python3 app.py)
unset LEAKED

pause "5/7  Guard humans: a developer commits a new key"
./install_hooks.sh workshop >/dev/null
(cd workshop && git config blindsweep.vault "$VAULT_ENV" && git add -A && git commit -qm "Sweep fixes" &&
  printf 'import stripe\n\nstripe.api_key = "sk_test_%s"\n' "$(LC_ALL=C tr -dc A-Za-z0-9 </dev/urandom | head -c 24)" > billing.py &&
  git add billing.py && git commit -m "Add billing" && echo && git show HEAD:billing.py)

pause "6/7  Guard AI agents: a coding agent tries to read .env and to hardcode a key"
for ev in '{"tool_name":"Read","tool_input":{"file_path":".env"}}' \
          '{"tool_name":"Bash","tool_input":{"command":"op run --environment x -- printenv"}}' \
          "{\"tool_name\":\"Write\",\"tool_input\":{\"file_path\":\"grok.py\",\"content\":\"GROK_KEY = \\\"xai-$(LC_ALL=C tr -dc A-Za-z0-9 </dev/urandom | head -c 40)\\\"\"}}"; do
  tool=$(echo "$ev" | $PY -c "import sys,json; e=json.load(sys.stdin); print(e['tool_name'], (e['tool_input'].get('file_path') or e['tool_input'].get('command')))")
  verdict=$(echo "$ev" | BLIND_SWEEP_VAULT="$VAULT_ENV" $PY guard_agent.py | $PY -c "import sys,json; d=sys.stdin.read(); print('⛔ '+json.loads(d)['hookSpecificOutput']['permissionDecisionReason'] if d.strip() else '✅ allowed')")
  echo "agent → $tool"; echo "   $verdict" | fold -s -w 100; echo
done

pause "7/7  Every repo you own: the naughty list"
$PY sweep_repos.py --limit 10 | tail -15
