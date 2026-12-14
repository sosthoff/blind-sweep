# Blind Sweep: Santa's Security Elf

**Security agents that handle your secrets without ever seeing them.**

Mission: *Santa's Security Elf* (Project made for 1Password × Grok Santa's Agenthon, Dec 12 2026).

```
Repo → Blind Sweep → 1Password Environment → Litmus Independent Oracles → Grok Bot Security Elf
```

Leaked credentials happen in the past, present, and future, so the elf covers all four layers:

| | What | How |
|---|---|---|
| **Sweep** (past) | Clean up secrets already in a repo, including git history | `sweep.py`: Grok (`grok-4.7`) triages and fixes every leak from *redacted* findings only; raw values pipe straight into a **1Password Environment** over stdin and code is rewritten to read env vars |
| **Rotate + Verify** | Make leaked values worthless — and prove it | `rotate_secret` revokes each key at the provider and updates the replacement in place in 1Password; `litmus.py` independently checks the repo, vault, and provider HTTP status (`401` vs `200`) and catches lying providers |
| **Guard** (future) | Stop new leaks from humans *and* AI coding agents | `pre-commit` hook auto-heals staged secrets; Claude Code `PreToolUse` hook blocks agents from reading/dumping secrets and vaults accidental writes |
| **Scale** | Every repo you own | `sweep_repos.py`: scans every GitHub repo locally into a ranked naughty list, with fix-to-PR support |

Throughout every run, an outbound `httpx` wire hook verifies **secrets seen by Grok: 0** (checking raw, base64, and hex encodings on the wire).

```
Security Elf sweeping workshop: 6 leaked secret(s) found
  🔐 F1 Slack bot token in .cursor/mcp.json → 1Password as SLACK_BOT_TOKEN
  🔐 F2 Stripe secret key in .env → 1Password as STRIPE_SECRET_KEY
  🔐 F3 xAI API key in app.py → 1Password as XAI_API_KEY
  🔐 F4 GitHub token in app.py → 1Password as GITHUB_TOKEN
  🔐 F5 Hardcoded password in config.json → 1Password as DB_PASSWORD
  🔐 F6 AWS access key in deploy.py → 1Password as AWS_ACCESS_KEY_ID
  ♻️  F1–F6 rotated at provider · new values → 1Password Environment
  🔎 rescan: 0 secret(s) left in the working tree
── Sweep report ──
  moved to 1Password: 6   rotated (old key dead): 6   left in files: 0   secrets seen by Grok: 0 (verified on the wire)
  litmus: pass
```

## Pieces

| File | Job |
|---|---|
| `scanner.py` | Format detectors (xAI, OpenAI, GitHub, AWS, Stripe, Slack, private keys) plus a vetted generic detector for `password=`-style assignments. Scans working tree **and git history**, computes per-process HMAC-SHA256 fingerprints, and keeps raw values inside `Finding.value` (models only receive `Finding.public()`). |
| `fixer.py` | `Vault.put` pipes values to `op environment secret edit/create NAME -` over **stdin** (never argv), editing existing names in place to avoid 1Password duplicates. `rewrite` converts literals to `os.environ.get(...)`, `process.env.X`, `${X}`, and strips/gitignores/untracks `.env`. Refuses to auto-rewrite raw private keys. |
| `sweep.py` | Grok (`grok-4.7`) tool-calling loop (`list_findings → show_context → fix_finding → rotate_secret / flag_for_rotation → rescan`) with an outbound `httpx.Client` wire leak detector, independent Litmus receipt recording, and async Grok Bot webhook dispatch. |
| `litmus.py` | Independent verification layer writing `runs/steps.jsonl` receipts for `fix_finding`, `rotate_secret`, `rescan`, and `claims_vs_receipts`. Verifies real disk/vault/HTTP state (`pass`, `misjudged`, `misread`, `fail`) so neither a lying provider nor a hallucinated summary goes unnoticed. |
| `grokbot_notify.py` | Stdlib-only, non-blocking, allowlist-redacted webhook emitter for the **Grok Bot Security Elf** (`litmus_misjudged`, `sweep_complete`, guard events). Secret values are stripped before serialization. |
| `guard_commit.py` + `install_hooks.sh` | Pre-commit hook (`fix` or `block` mode, per-repo or global `core.hooksPath` with safe `realpath` chaining). |
| `guard_agent.py` + `install_agent_guard.py` | Coding-agent `PreToolUse` hook denying reads/greps/globs of `.env`/keys and secret-dumping shell commands (`printenv`, `git show`, `op read`, `--reveal`, `python -c`, etc.), and auto-vaulting keys written into code. |
| `sweep_repos.py` | Clones every repo you own into `~/.blind-sweep/repos`, scans locally, prints a ranked naughty list, and supports `--fix owner/repo` + `--open-pr`. |
| `demo/make_workshop.py` | Builds a fresh leaky "Toy Tracker" repo at runtime with **6 randomly generated fake** live secrets in the working tree (`app.py`, `deploy.py`, `config.json`, `.env`, `.cursor/mcp.json`) so no secret-looking strings are ever committed to this repo. |
| `demo/keyservice.py` | "North Pole Cloud": local mock provider (stores only key hashes, atomic state writes) where leaked keys return `200` before rotation and `401` after — plus a **Lying Provider** mode (`KEYSERVICE_LIE=1` or `POST /lie`) that returns `ok` while secretly leaving old keys active (`200`). |
| `ui/server.py` + `ui/index.html` | Live 4-tab presenter dashboard (stdlib HTTP + SSE, single HTML file, no build step). Streams real Grok tool calls, 1Password Environment writes, North Pole Cloud status, animated North Pole Workshop + Christmas tree, Litmus receipts, and Grok Bot alert status. |
| `tests/verify_local.py` + `tests/verify_vault.py` | Offline verification suites covering scanner hardening, private key safety, agent & commit guards, wire-level leak detection, Litmus oracles (honest & lying provider), Grok Bot webhook redaction, and in-place 1Password vault updates. |

## Setup (once per laptop)

Needs Python 3.9+, the 1Password app with **Settings → Developer → Integrate with 1Password CLI**,
1Password CLI ≥ 2.41, an xAI API key with credits, and `gh` (for `sweep_repos.py`).

```bash
git clone git@github.com:sosthoff/blind-sweep.git && cd blind-sweep
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
op environment create blind-sweep-stage         # → VAULT_ENV
op environment list                             # GROK_ENV = an Environment holding XAI_API_KEY
export GROK_ENV=<id> VAULT_ENV=<id>
```

CLI usage:
```bash
op run --environment $GROK_ENV -- .venv/bin/python sweep.py path/to/repo --vault $VAULT_ENV
./install_hooks.sh --global && git config --global blindsweep.vault $VAULT_ENV   # every repo
.venv/bin/python install_agent_guard.py path/to/project     # or --user for all projects
.venv/bin/python sweep_repos.py                              # naughty list
```

## Live dashboard (recommended for presenting)

```bash
op run --environment $GROK_ENV -- .venv/bin/python ui/server.py --vault $VAULT_ENV
open http://127.0.0.1:8800
```

A **3-tab live presenter view**, driven by the real agent (no mock data):

1. **Sweep & Rotate** — Opens onto the fresh workshop (`Ready to Scan`, live wire inspector waiting) with an above-the-fold **North Pole Workshop** & **Litmus Receipts** hero row, a live 5-phase sweep progress strip, **Workshop Repo** (masked secrets), **What Grok Sees** (`grok-4.7`), **1Password Environment**, and **North Pole Cloud**. Clicking **▶ Run the Security Elf** reveals the 6 live leaks (`⚠ WORKSHOP EMERGENCY`), ticks live wire checks while `0 Secrets Seen by Grok` stays locked, moves & rotates every key, and launches the Santa sleigh + `CHRISTMAS SAVED` finale on `6/6` Litmus `Pass`.
2. **Proof** — Live 5-card run scorecard plus side-by-side execution proving zero secrets remain on disk (bare `python3 app.py` fails), old leaked keys return `401 REVOKED` at North Pole Cloud, and `op run` injects the brand-new rotated keys at runtime.
3. **Guards** — One-click test of both future-leak defenses side-by-side: real human `pre-commit` auto-heal on the left and real AI coding-agent `PreToolUse` denials on the right.

*(For multi-repo GitHub scanning from the CLI once `gh auth login` is configured, run `.venv/bin/python sweep_repos.py`.)*

### Demoing the Lying Provider + Litmus Receipts

In the **North Pole Cloud** panel header, check **Lying Provider** and click **▶ Run the Security Elf**:
- North Pole Cloud issues a replacement key and returns `"ok": true`, **but secretly leaves the old leaked key active (`HTTP 200`)**.
- Litmus (`litmus.py`) independently probes the old key at `/check`, catches `expected 401, got 200`, marks the receipt **`Misjudged`**, triggers the high-contrast **`LITMUS: MISJUDGED`** callout, re-ignites the toy on the conveyor belt, flickers the tree bulb red, recoils the elves, and fires a redacted `litmus_misjudged` alert to the **Grok Bot Security Elf**.

### Optional: Grok Bot Security Elf Webhook

To send live redacted alerts (`litmus_misjudged`, `sweep_complete`, and guard events) to a Grok Bot automation webhook, export both variables before starting `ui/server.py` or `sweep.py`:

```bash
export GROK_BOT_WEBHOOK_URL="https://..."
export GROK_BOT_WEBHOOK_KEY="..."
```

- Only allowlisted metadata (`event`, `repo`, `file`, `kind`, `env_var`, `fingerprint`, `outcome`, `litmus_verdict`, `wire_secrets_seen`) is ever sent — secret values are strictly dropped.
- Dispatches run asynchronously on a daemon thread with a 4-second timeout so a slow or unreachable endpoint never stalls a sweep. The header **Grok Bot Elf** pill updates live when configured or alerted.

## Verification

```bash
python3 tests/verify_local.py
python3 tests/verify_vault.py
python3 tests/verify_ui.py
```
