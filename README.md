# 🧝 Blind Sweep: Santa's Security Elf

**Security agents that handle your secrets without ever seeing them.**

Mission: *Santa's Security Elf* (1Password × Grok Santa's Agenthon, Dec 12 2026).

Leaked credentials happen in three places, so the elf works in three:

| | What | How |
|---|---|---|
| **Sweep** (past) | Clean up secrets already in a repo, including git history | `sweep.py`: Grok triages and fixes every leak from *redacted* findings; values go straight into a **1Password Environment** and code is rewritten to read env vars |
| **Rotate** | Make the leaked values worthless | `rotate_secret` revokes each key at the provider and stores the replacement **only in 1Password** |
| **Guard** (future) | Stop new leaks from humans *and* AI agents | `pre-commit` hook that heals commits; a coding-agent hook that keeps agents away from secrets |
| **Scale** | Every repo you own | `sweep_repos.py`: a naughty list across GitHub, and fix-to-PR |

Throughout, the sweep report proves **secrets seen by Grok: 0**.

```
🧝 Security Elf sweeping workshop: 6 leaked secret(s) found
  🔐 F3 xAI API key in app.py → 1Password as XAI_API_KEY
  🔐 F5 Hardcoded password in config.json → 1Password as DB_PASSWORD
  ...
  ♻️  F3 xAI API key rotated: old key revoked, new key → 1Password as XAI_API_KEY
  ♻️  F6 AWS access key rotated: old key revoked, new key → 1Password as AWS_ACCESS_KEY_ID
  🔎 rescan: 0 secret(s) left in the working tree
── Sweep report ──
  moved to 1Password: 5   rotated (old key dead): 6   left in files: 0   secrets seen by Grok: 0
```

## Pieces

| File | Job |
|---|---|
| `scanner.py` | Format detectors (xAI, OpenAI, GitHub, AWS, Stripe, Slack, private keys) plus a vetted generic detector for `password=`-style assignments (whole-word names, random-looking values, skips `${{ secrets.X }}`, env lookups, minified/generated files). Scans working tree **and git history**. Values never leave `Finding`; models get `Finding.public()`. |
| `fixer.py` | `Vault.put` pipes values to `op environment secret create NAME -` over **stdin** (never argv). `rewrite` → `os.environ.get(...)` (Python), `process.env.X` (JS), `${X}` (JSON/YAML), and strips/gitignores/untracks `.env` files. |
| `sweep.py` | Grok (`grok-4.7`, tool calling): `list_findings → show_context → fix_finding → rotate_secret / flag_for_rotation → rescan`. Every tool result is redacted again and every byte sent to Grok is checked for leaks. |
| `guard_commit.py` + `install_hooks.sh` | Pre-commit hook. `fix` mode: vault, rewrite, re-stage, commit goes through clean. `block` mode: refuse. Per repo or global (`core.hooksPath`, chains to the repo's own hook). |
| `guard_agent.py` + `install_agent_guard.py` | Claude Code `PreToolUse` hook: denies reading `.env`/keys/credentials, secret-dumping commands (`cat .env`, `printenv`, `op read`, `--reveal`, even `op run -- printenv`), and when an agent writes a key into code, vaults it and tells the agent which env var to use. Redacted audit log in `~/.blind-sweep/agent-guard.log`. |
| `sweep_repos.py` | Clones every repo you own into `~/.blind-sweep/repos`, scans locally, prints a ranked naughty list. `--fix owner/repo` runs the elf on a branch and commits; `--open-pr` pushes and opens a PR with the report. |
| `demo/make_workshop.py` | Builds a fresh leaky "Toy Tracker" repo with **randomly generated fake** secrets (one only in history). Reset between demos. |
| `ui/server.py` + `ui/index.html` | Live presenter dashboard: stdlib HTTP + server-sent events streaming the sweep (`sweep.LISTENERS`), plus endpoints for the proof, guards and naughty list. One HTML file, no build step. |
| `demo/keyservice.py` | "North Pole Cloud": a fake provider (stores only key hashes) so rotation is real in the demo: a leaked key answers 200 before the sweep, 401 after. |

## Setup (once per laptop)

Needs Python 3.9+, the 1Password app with **Settings → Developer → Integrate with 1Password CLI**,
1Password CLI ≥ 2.41, an xAI API key with credits, and `gh` (for `sweep_repos.py`).

```bash
git clone git@github.com:sosthoff/blind-sweep.git && cd blind-sweep
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
op environment create blind-sweep-demo          # → VAULT_ENV
op environment list                             # GROK_ENV = an Environment holding XAI_API_KEY
export GROK_ENV=<id> VAULT_ENV=<id>
```

Real use:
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

A five-step presenter view, driven by the real agent (no mock data): **The leak → Sweep & rotate → Proof → Guards → Every repo**.
Click the big button (or press →) to advance; **↺ Reset demo** gives a fresh leaky repo before each run.
The page shows the repo with secrets masked, a live feed of exactly what Grok sees, the 1Password
Environment filling up, and the provider flipping each leaked key from `200 · LIVE` to `401 · REVOKED`.
Secret values never reach the browser. A full sweep takes about 40 seconds.

## Terminal demo (~3 minutes)

```bash
demo/run_demo.sh      # Enter advances; starts the fake provider itself
```

1. **The leaky repo**: keys in code, a DB password in config, Stripe in `.env`, Slack in an MCP config, and an AWS key "removed" but still in git history.
2. **It all works**, including the leaked key at the provider (HTTP 200). *That's the problem.*
3. **Run the elf.** 🔐 lines: Grok names and fixes each leak from `xai-****` previews. ♻️ lines: every key rotated, including the one in history.
4. **Proof**: leaked key now **401**. App **BROKEN** without 1Password, **running** with `op run` on brand-new keys nobody has seen.
5. **Guard humans**: a developer commits a Stripe key, and the commit fixes itself.
6. **Guard AI agents**: an agent tries `Read .env`, `op run -- printenv` and hardcoding a key: all denied, with the key vaulted and the agent told what to use instead.
7. **Scale**: the naughty list across every GitHub repo you own.

**Punchline:** *"Five secrets moved, six keys rotated, two guards installed, and Grok saw zero secrets."*

## Not done yet / ideas
- Agent guard is verified with Claude Code's hook format via piped events; Cursor and Grok Build adapters next.
- Real provider rotation (GitHub fine-grained tokens, AWS IAM, xAI management API).
- `--open-pr` pushes and opens a PR via `gh`; tested up to the local commit.
- Per-agent scoped Environments (an MCP server only gets its own token).
