"""Blind Sweep: Santa's Security Elf.

Finds leaked credentials in a repo, moves them into a 1Password Environment and
rewrites the code to read env vars, while Grok only ever sees redacted findings.

    op run --environment <grok-env-id> -- python sweep.py <repo> --vault <environment>
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

from openai import OpenAI

import fixer
import scanner

MODEL = os.environ.get("SWEEP_MODEL", "grok-4.7")
MAX_TURNS = 30
KEYSERVICE = os.environ.get("KEYSERVICE_URL", "http://127.0.0.1:8765")

SYSTEM = """You are Santa's Security Elf. You clean leaked credentials out of a code repository.
You never see secret values: only redacted findings. Values are moved by your tools, not by you.

Work like this:
1. Call list_findings. Use show_context when you need to understand how a secret is used.
2. For each finding in the working tree, call fix_finding with a good UPPER_SNAKE_CASE env var name.
   Reuse the name the code already uses when there is one (e.g. XAI_API_KEY). For a generic key such
   as "password" inside a database block, choose a descriptive name like DB_PASSWORD.
3. Every leaked key should be considered compromised. Call rotate_secret for each finding:
   for working-tree findings use the same env var name you used in fix_finding; for findings marked
   only_in_git_history (which editing files cannot remove) use the name the code used.
   If rotation fails (provider unsupported or unreachable), call flag_for_rotation instead.
4. Call rescan to confirm the working tree is clean.
5. Finish with a short report: what you fixed, what you rotated, anything that still needs a human,
   and one sentence on risk.
Never ask for or guess secret values."""

TOOLS = [
    {"type": "function", "function": {
        "name": "list_findings", "description": "List leaked credentials found in the repo (redacted).",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "show_context", "description": "Show the code around a finding, with secrets redacted.",
        "parameters": {"type": "object", "properties": {"finding_id": {"type": "string"}},
                       "required": ["finding_id"]}}},
    {"type": "function", "function": {
        "name": "fix_finding",
        "description": "Move the secret into the 1Password Environment under env_var_name and rewrite "
                       "the file to read it from the environment.",
        "parameters": {"type": "object", "properties": {
            "finding_id": {"type": "string"},
            "env_var_name": {"type": "string", "description": "UPPER_SNAKE_CASE"}},
            "required": ["finding_id", "env_var_name"]}}},
    {"type": "function", "function": {
        "name": "flag_for_rotation",
        "description": "Record that a secret must be rotated at its provider (e.g. it is in git history).",
        "parameters": {"type": "object", "properties": {
            "finding_id": {"type": "string"}, "reason": {"type": "string"}},
            "required": ["finding_id", "reason"]}}},
    {"type": "function", "function": {
        "name": "rotate_secret",
        "description": "Revoke the leaked key at its provider and store the replacement in the 1Password "
                       "Environment under env_var_name. You never see either key.",
        "parameters": {"type": "object", "properties": {
            "finding_id": {"type": "string"},
            "env_var_name": {"type": "string", "description": "UPPER_SNAKE_CASE"}},
            "required": ["finding_id", "env_var_name"]}}},
    {"type": "function", "function": {
        "name": "rescan", "description": "Scan the working tree again and report what is left.",
        "parameters": {"type": "object", "properties": {}}}},
]

C = {"dim": "\033[2m", "red": "\033[31m", "green": "\033[32m", "yellow": "\033[33m",
     "bold": "\033[1m", "off": "\033[0m"} if sys.stdout.isatty() else dict.fromkeys(
    ["dim", "red", "green", "yellow", "bold", "off"], "")


LISTENERS = []  # callables(kind, data) for the live dashboard


def emit(_event, **data):
    for listener in LISTENERS:
        listener(_event, data)


def say(color, text):
    print(f"{C[color]}{text}{C['off']}")


class Sweep:
    def __init__(self, root, vault):
        self.root, self.vault = root, vault
        self.findings = {f.id: f for f in scanner.scan(root)}
        self.all_values = {f.value for f in self.findings.values()}
        self.fixed, self.rotate, self.rotated, self.outbound = [], [], [], []

    def redact(self, text):
        for f in self.findings.values():
            text = text.replace(f.value, f"[REDACTED {f.id}]")
        for v in self.all_values:  # includes replacement keys from rotation
            text = text.replace(v, "[REDACTED]")
        return text

    def leaks(self):
        blob = "\n".join(self.outbound)
        return sum(1 for v in self.all_values if v in blob)

    # ---- tools -------------------------------------------------------------
    def list_findings(self):
        return [f.public() for f in self.findings.values()]

    def show_context(self, finding_id):
        f = self.findings[finding_id]
        if f.commit:
            return {"note": f"{f.path} no longer contains it; it was added in commit {f.commit[:7]}."}
        with open(os.path.join(self.root, f.path)) as fh:
            lines = fh.read().splitlines()
        lo, hi = max(0, f.line - 4), min(len(lines), f.line + 3)
        return {"file": f.path, "lines": self.redact("\n".join(
            f"{i + 1:>4} {lines[i]}" for i in range(lo, hi)))}

    def fix_finding(self, finding_id, env_var_name):
        f = self.findings[finding_id]
        if f.commit:
            return {"error": "This one only lives in git history. Use flag_for_rotation."}
        if not fixer.NAME_RX.match(env_var_name):
            return {"error": "env_var_name must be UPPER_SNAKE_CASE"}
        if any(done is f for done, _ in self.fixed):
            return {"ok": True, "note": "already fixed earlier"}
        say("yellow", f"  🔐 {f.id} {f.kind} in {f.path} → 1Password as {env_var_name}")
        stored = self.vault.put(env_var_name, f.value, f.fingerprint)
        edited = fixer.rewrite(self.root, f, env_var_name)
        self.fixed.append((f, env_var_name))
        emit("fixed", id=f.id, kind=f.kind, file=f.path, name=env_var_name)
        return {"ok": True, "vault": stored, "code": edited}

    def flag_for_rotation(self, finding_id, reason):
        f = self.findings[finding_id]
        say("red", f"  ♻️  {f.id} {f.kind} must be rotated: {reason}")
        self.rotate.append((f, reason))
        emit("flagged", id=f.id, kind=f.kind, reason=reason)
        return {"ok": True}

    def rotate_secret(self, finding_id, env_var_name):
        f = self.findings[finding_id]
        if not fixer.NAME_RX.match(env_var_name):
            return {"error": "env_var_name must be UPPER_SNAKE_CASE"}
        req = urllib.request.Request(f"{KEYSERVICE}/rotate", method="POST", data=b"",
                                     headers={"Authorization": f"Bearer {f.value}"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                new = json.load(r)["new_key"]
        except urllib.error.HTTPError as e:
            return {"error": f"provider refused rotation (HTTP {e.code})"}
        except (urllib.error.URLError, OSError):
            return {"error": "provider unreachable"}
        self.all_values.add(new)
        self.vault.stored.pop(f.fingerprint, None)
        self.vault.put(env_var_name, new, scanner.hashlib.sha256(new.encode()).hexdigest()[:10])
        say("green", f"  ♻️  {f.id} {f.kind} rotated: old key revoked, new key → 1Password as {env_var_name}")
        self.rotated.append((f, env_var_name))
        emit("rotated", id=f.id, kind=f.kind, name=env_var_name)
        return {"ok": True, "old_key": "revoked at provider", "new_key": f"stored in 1Password as {env_var_name}"}

    def rescan(self):
        left = [f for f in scanner.scan(self.root) if not f.commit]
        say("dim", f"  🔎 rescan: {len(left)} secret(s) left in the working tree")
        emit("rescan", remaining=len(left))
        return {"remaining_in_working_tree": [f.public() for f in left]}


def run_sweep(repo, vault_env, dry_run=False):
    """Run the elf on a repo. Returns (sweep, final_report_text)."""
    if not os.environ.get("XAI_API_KEY"):
        sys.exit("Missing XAI_API_KEY. Run with: op run --environment <id> -- python sweep.py ...")

    sweep = Sweep(repo, fixer.Vault(vault_env, dry_run))
    say("bold", f"🧝 Security Elf sweeping {repo}: {len(sweep.findings)} leaked secret(s) found")
    report = ""
    emit("start", findings=[f.public() for f in sweep.findings.values()])
    if not sweep.findings:
        return sweep, "No leaked secrets found."

    client = OpenAI(api_key=os.environ["XAI_API_KEY"], base_url="https://api.x.ai/v1")
    messages = [{"role": "system", "content": SYSTEM},
                {"role": "user", "content": f"Sweep the repo '{os.path.basename(os.path.abspath(repo))}'."}]
    sweep.outbound += [m["content"] for m in messages]

    for _ in range(MAX_TURNS):
        emit("thinking")
        msg = client.chat.completions.create(model=MODEL, messages=messages, tools=TOOLS).choices[0].message
        if not msg.tool_calls:
            report = sweep.redact(msg.content or "")
            print("\n" + report)
            emit("report_text", text=report)
            break
        messages.append(msg.model_dump(exclude_none=True))
        if msg.content:
            emit("grok_says", text=sweep.redact(msg.content))
        for call in msg.tool_calls:
            args_ = json.loads(call.function.arguments or "{}")
            emit("tool_call", name=call.function.name, args=args_)
            try:
                result = getattr(sweep, call.function.name)(**args_)
            except Exception as e:
                result = {"error": sweep.redact(f"{type(e).__name__}: {e}")}
            content = sweep.redact(json.dumps(result))
            sweep.outbound.append(content)
            messages.append({"role": "tool", "tool_call_id": call.id, "content": content})
            emit("tool_result", name=call.function.name, result=json.loads(content), leaks=sweep.leaks())
    else:
        say("red", "The elf ran out of steps.")

    left = [f for f in scanner.scan(repo) if not f.commit]
    say("bold", "\n── Sweep report ──")
    say("green", f"  moved to 1Password: {len(sweep.fixed)}")
    say("green", f"  rotated (old key dead): {len(sweep.rotated)}")
    say("red" if sweep.rotate else "green", f"  must rotate:        {len(sweep.rotate)}")
    say("red" if left else "green", f"  left in files:      {len(left)}")
    say("green" if sweep.leaks() == 0 else "red", f"  secrets seen by Grok: {sweep.leaks()}")
    emit("done", moved=len(sweep.fixed), rotated=len(sweep.rotated), flagged=len(sweep.rotate),
         left=len(left), leaks=sweep.leaks())
    return sweep, report


def main():
    ap = argparse.ArgumentParser(description="Santa's Security Elf")
    ap.add_argument("repo")
    ap.add_argument("--vault", required=True, help="1Password Environment ID or name to store secrets in")
    ap.add_argument("--dry-run", action="store_true", help="don't write to 1Password")
    args = ap.parse_args()
    run_sweep(args.repo, args.vault, args.dry_run)


if __name__ == "__main__":
    main()
