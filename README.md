# 🧝 Blind Sweep: Santa's Security Elf

**The security agent that never sees your secrets.**

Mission: *Santa's Security Elf* (1Password × Grok Santa's Agenthon, Dec 12 2026).

Point it at a repo full of leaked credentials. Grok triages and fixes every leak, but it only
ever sees redacted findings (`xai-****(52 chars)`). The real values go straight from a local
scanner into a **1Password Environment**, and the code is rewritten to read env vars. The app
keeps working under `op run`, and the report proves **secrets seen by Grok: 0**.

```
🧝 Security Elf sweeping workshop: 6 leaked secret(s) found
  🔐 F1 Slack bot token in .cursor/mcp.json → 1Password as SLACK_BOT_TOKEN
  🔐 F2 Stripe secret key in .env → 1Password as STRIPE_SECRET_KEY
  🔐 F3 xAI API key in app.py → 1Password as XAI_API_KEY
  🔐 F4 GitHub token in app.py → 1Password as GITHUB_TOKEN
  🔐 F5 Hardcoded password in config.json → 1Password as DB_PASSWORD
  ♻️  F6 AWS access key must be rotated: only in git history (commit 61c3a20) ...
  🔎 rescan: 0 secret(s) left in the working tree
── Sweep report ──
  moved to 1Password: 5   must rotate: 1   left in files: 0   secrets seen by Grok: 0
```

## How it works

| Piece | Job |
|---|---|
| `scanner.py` | Regex detectors (xAI, OpenAI, GitHub, AWS, Stripe, Slack, private keys, `password=`-style assignments) over the working tree **and git history**. Values stay inside `Finding`; the model gets `Finding.public()` only. |
| `fixer.py` | `Vault.put` pipes each value to `op environment secret create NAME -` over **stdin** (never argv). `rewrite` swaps the literal for `os.environ.get(...)` in Python, `process.env.X` in JS, `${X}` in JSON/YAML, and removes `.env` lines + gitignores/untracks the file. |
| `sweep.py` | Grok (`grok-4.7`, tool calling) drives `list_findings → show_context → fix_finding / flag_for_rotation → rescan`. Every tool result is redacted again, and every byte sent to Grok is checked against the real values for the leak counter. |
| `demo/make_workshop.py` | Builds a fresh leaky "Toy Tracker" repo with **randomly generated fake** secrets (incl. one only in git history). Run it to reset between demos. |

Design choices worth telling judges:
- **Model sees fingerprints, tools touch values.** Same pattern as the starter elf, applied to cleanup.
- **History is honest:** editing files can't un-leak a commit, so the elf flags those for rotation instead of pretending.
- **Secrets never on the command line**: stdin JSON into `op`, so nothing shows in `ps` or shell history.

## Setup (once per laptop)

Needs: Python 3.9+, 1Password app with **Settings → Developer → Integrate with 1Password CLI** on,
1Password CLI ≥ 2.41, and an xAI API key with credits.

```bash
git clone <this repo> && cd blind-sweep
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
op environment create blind-sweep-demo          # note the ID → VAULT_ENV
# GROK_ENV: an Environment that holds XAI_API_KEY (e.g. your santa-elf one)
op environment list
export GROK_ENV=<id with XAI_API_KEY> VAULT_ENV=<blind-sweep-demo id>
```

## Demo script (~2 minutes)

```bash
demo/run_demo.sh      # press Enter to advance each step
```

1. **"Here's a normal workshop repo."** It prints the leaked lines: an xAI key and GitHub token in code, a DB password in config, a Stripe key in `.env`, a Slack token in an MCP config. *"And the AWS key someone 'removed' is still in git history."*
2. **"The app works, because the secrets are hardcoded."**
3. **Run the elf.** Point at the 🔐 lines: Grok picks names and fixes each leak, but look at what it actually saw: `xai-****`. Then the ♻️ line: it knows history can't be fixed by editing, so it says rotate.
4. **Show the diff**: literals became env var references.
5. **App without 1Password → BROKEN.** **App with `op run` → running.** Open the 1Password app and show the `blind-sweep-demo` Environment now holds the 5 secrets.
6. **Punchline:** *"secrets seen by Grok: 0."* The security agent cleaned up the secrets without ever seeing them.

## Ideas if there's time
- Risky-permissions check: read `AGENTS.md` / `.cursor/mcp.json` and flag agents with shell + file access to secret-bearing files.
- Per-agent scoped Environments ("this MCP server only gets SLACK_BOT_TOKEN").
- `--commit` flag that commits the fix on a branch and opens a PR.
- Detect more formats (Anthropic, Google, JWTs, connection strings).
