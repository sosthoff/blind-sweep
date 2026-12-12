# blind-sweep — Overall Plan & Team Split (for Jon)

**Event:** 1Password × Grok Bot Santa's Agenthon (Dec 12, 2026)  
**Hard Deadline:** **4:30 PM PST** (Public GitHub repo + short YouTube demo video)  
**Working Branch:** `ethan/litmus-grokbot` (pull from here; we will merge to `main` together before code freeze)

---

## 1. Overall Pitch & Judging Strategy (25-Point Rubric)

We are hitting all 5 judging buckets with one cohesive, live demo:

1. **1Password (5 pts):** Runtime secrets stay in 1Password Developer Environments and never enter the LLM context—**wire-verified at `0 secrets seen by Grok`** by an outbound HTTP byte hook (`httpx`) scanning raw, base64, and hex encodings, plus a real `/api/vault` 1Password panel.
2. **Grok Bot (5 pts):** A persistent **Security Elf** teammate (Grok Bot webhook routine) receives strictly redacted JSON alerts on every sweep, Litmus `misjudged` failure, commit-guard fix, and agent-guard deny—maintaining persistent repeat-offender counts across runs and alerting us in chat (not a one-off CLI script).
3. **Technical Execution & Observability / Litmus (5 pts):** Every action writes a deterministic `runs/steps.jsonl` receipt verified by independent oracles (`op` vault check, file rescan, live `401` probe). Toggling **Lying provider** makes key rotation return a new key without revoking the old one, and Litmus catches `expected 401, got 200 -> misjudged`.
4. **Usefulness & Challenge Relevance (5 pts):** Stops leaked secrets across the full lifecycle—pre-sweep remediation, agent guardrails (`guard_agent.py`), pre-commit hooks, and continuous Grok Bot alerting.
5. **Holiday Magic / Wow Factor (5 pts):** The **North Pole Workshop** live UI features 6 conveyor-belt toys labeled by secret (`Slack`, `Stripe`, `xAI`, `GitHub`, `DB`, `AWS`) that explode/smoke when leaked, Security Elves sprinting in to repair them, blasts clearing cleanly on Litmus `pass`, and re-exploding on `misjudged`.

---

## 2. What Ethan Has Done & Is Working On Right Now (`ethan/litmus-grokbot`)

- **Completed & verified on `ethan/litmus-grokbot`:**
  - Security/audit hardening (private-key auto-fix refusal, false-positive fixes, HMAC-salted fingerprints, hardened `guard_agent.py`, atomic `keyservice.py` writes, strict `401`-only revoked check).
  - Wire-verified `0 secrets seen by Grok` outbound HTTP byte check + real `/api/vault` 1Password panel.
  - Litmus deterministic receipts (`runs/steps.jsonl`) + **Lying provider** mode (`KEYSERVICE_LIE=1` / UI toggle) catching `misjudged`.
  - Grok Bot webhook emitter (`grokbot_notify.py`) + live persistent Security Elf webhook routine.
  - Upgraded **North Pole Workshop** SVG (`7578af2`) with 6 distinct conveyor-belt toys labeled by secret type + polished Security Elves + SSE-driven blast/smoke/repair animations.
- **Working on right now:**
  - Wiring `GROK_BOT_WEBHOOK_URL` and `GROK_BOT_WEBHOOK_KEY` into the `santa-elf` 1Password Environment and running a full live end-to-end test of the Grok Bot alert + Lying Provider demo.
  - Polishing any final demo timing/UI rough edges before merge.

---

## 3. What Jon Can Own in Parallel (Zero Merge Conflicts)

1. **README + Repo Polish:**
   - Tight top-of-README pitch, architecture diagram (`Repo -> Blind Sweep -> 1Password Env -> Litmus Oracle -> Grok Bot Security Elf`), quickstart commands, and screenshots/GIF once we merge.
2. **2-Minute Demo Script & YouTube Video Plan:**
   - Lock in the beat-by-beat flow:
     1. Leaky workshop exploding on the conveyor belt.
     2. Click **Run the Security Elf** -> real 1Password vault fills live + wire-verified `0 secrets seen by Grok` + blasts clear on Litmus `pass`.
     3. Toggle **Lying provider** -> Litmus catches `expected 401, got 200 -> misjudged` -> toy re-explodes + live Grok Bot Security Elf alert fires in chat.
     4. Quick flash of commit/agent guard blocking a leak attempt.
3. **Step 5 (`Every repo` Naughty List) Call:**
   - Decide whether to wire 2–3 tiny local holiday demo repos (`sleigh-nav`, `reindeer-ops`, `elf-payroll`) so Step 5 runs in 2 seconds with zero GitHub rate-limit risk, OR skip Step 5 in the 2-minute video to keep it punchy.
4. **PR / Merge Review:**
   - Pull `ethan/litmus-grokbot`, test locally, and help merge cleanly into `main` before code freeze.

---

## 4. Schedule to 4:30 PM PST

- **1:50 – 2:30 PM:** Ethan finishes live Grok Bot webhook test + UI polish; Jon preps README, demo script, and Step 5 decision.
- **2:30 – 3:15 PM:** Merge `ethan/litmus-grokbot` -> `main`, run full dry-run rehearsal on one laptop, fix any last edge cases.
- **3:15 – 3:30 PM:** Code freeze.
- **3:30 – 4:05 PM:** Record, trim, and upload short YouTube demo video (< 2 min).
- **4:05 – 4:20 PM:** Final submission (GitHub repo + YouTube link) with buffer before the **4:30 PM** hard cutoff.
