"""Agent guard: a PreToolUse hook that keeps coding agents away from secrets.

Speaks the Claude Code hook protocol (JSON on stdin, decision JSON on stdout):
  * Read/Grep of secret files (.env, *.pem, id_rsa, credentials...)  -> denied
  * Bash that dumps secrets (cat .env, printenv, op read, --reveal)   -> denied
  * Write/Edit whose new content contains a secret                    -> denied; the value is
    moved into 1Password and the agent is told which env var to reference instead
Every decision is logged (redacted) to ~/.blind-sweep/agent-guard.log.
Vault: $BLIND_SWEEP_VAULT or `git config blindsweep.vault`.
"""

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixer  # noqa: E402
import scanner  # noqa: E402

LOG = Path.home() / ".blind-sweep" / "agent-guard.log"
SECRET_FILE = re.compile(
    r"""(?ix)(^|[/\s"'=])(
        \.env(?!\.(example|sample|template|dist)\b)(\.[\w.-]+)?   # .env, .env.local ...
      | [\w.-]+\.(pem|key|p12|pfx|keystore)
      | id_(rsa|dsa|ecdsa|ed25519)(?!\.pub)
      | \.(npmrc|pypirc|netrc|pgpass)
      | \.aws/credentials | \.docker/config\.json | \.kube/config
      | (credentials|secrets?|service[-_]account)\.(json|ya?ml|toml)
    )(?=$|[\s"';|&)<>])""")
DUMP_CMDS = re.compile(
    r"""(?x)(^\s*|[;&|]\s*|\$\(\s*)(printenv|env|export\s+-p|set)\s*($|[;&|>])
      | \bop\s+(read|item\s+get|environment\s+secret\s+get)\b | --reveal\b
      | \bsecurity\s+find-(generic|internet)-password\b.*\s-w\b""")
READERS = re.compile(r"\b(cat|less|more|head|tail|bat|grep|rg|awk|sed|cp|mv|scp|curl|base64|xxd|strings|source|\.)\b")


def decide(event):
    tool, inp = event.get("tool_name", ""), event.get("tool_input", {}) or {}
    cwd = event.get("cwd") or os.getcwd()

    if tool in {"Read", "NotebookRead"}:
        path = inp.get("file_path", "") or inp.get("notebook_path", "")
        if SECRET_FILE.search(path):
            return deny(f"{Path(path).name} holds secrets. Don't read it; run the program with "
                        "`op run --environment <id> -- <command>` so secrets arrive as env vars.")
    if tool == "Grep":
        target = f"{inp.get('path', '')} {inp.get('glob', '')}"
        if SECRET_FILE.search(target):
            return deny("Searching secret files is blocked. Reference env var names instead of values.")
    if tool == "Bash":
        cmd = inp.get("command", "")
        inner = re.split(r"\s--\s", cmd, maxsplit=1)[-1]  # the command op run launches
        if re.match(r"\s*op\s+run\b", cmd) and not DUMP_CMDS.search(inner):
            return None  # op run is the sanctioned way to use secrets
        if DUMP_CMDS.search(cmd) or DUMP_CMDS.search(inner) or (SECRET_FILE.search(cmd) and READERS.search(cmd)):
            return deny("That command would put secret values into your context. Use "
                        "`op run --environment <id> -- <command>` and reference env var names.")
    if tool in {"Write", "Edit", "MultiEdit", "NotebookEdit"}:
        path = inp.get("file_path", "") or inp.get("notebook_path", "")
        texts = [inp.get("content", ""), inp.get("new_string", ""), inp.get("new_source", "")]
        texts += [e.get("new_string", "") for e in inp.get("edits", []) or []]
        hits = [h for t in texts if t for h in scanner._scan_text(t, path)]
        if SECRET_FILE.search(path) and any(texts):
            return deny(f"Writing to {Path(path).name} is blocked: secrets belong in 1Password, not files.")
        if hits:
            return deny(vault_hits(hits, path, cwd))
    return None


def vault_hits(hits, path, cwd):
    vault_env = os.environ.get("BLIND_SWEEP_VAULT") or subprocess.run(
        ["git", "config", "blindsweep.vault"], cwd=cwd, capture_output=True, text=True).stdout.strip()
    js = Path(path).suffix in {".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}
    msgs = []
    for i, (kind, line, value, hint) in enumerate(hits):
        f = scanner.Finding(f"A{i}", kind, path, line, value, hint)
        name = env_name(f)
        ref = f"process.env.{name}" if js else f'os.environ["{name}"]' if path.endswith(".py") else "${" + name + "}"
        if vault_env:
            try:
                fixer.Vault(vault_env).put(name, value, f.fingerprint)
                msgs.append(f"{kind} ({f.redacted()}) is now stored in 1Password as {name}; write {ref} instead.")
                continue
            except Exception as e:
                msgs.append(f"{kind} could not be vaulted ({type(e).__name__}); use {ref} and ask the user to store it.")
                continue
        msgs.append(f"{kind} ({f.redacted()}) must not be written to a file; use {ref} and have the user store it in 1Password.")
    return "Secret detected in your edit to " + Path(path).name + ". " + " ".join(msgs) + \
        " Then retry the edit without the literal value, and run the code with `op run`."


def env_name(f):
    hint = re.sub(r"[^A-Za-z0-9]+", "_", f.name_hint).strip("_").upper()
    if hint and hint not in {"PASSWORD", "TOKEN", "SECRET", "API_KEY", "KEY"}:
        return hint if fixer.NAME_RX.match(hint) else "_" + hint
    return re.sub(r"[^A-Za-z0-9]+", "_", f.kind).strip("_").upper()


def deny(reason):
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                   "permissionDecision": "deny", "permissionDecisionReason": reason}}


def log(event, decision):
    LOG.parent.mkdir(parents=True, exist_ok=True)
    inp = event.get("tool_input", {}) or {}
    target = inp.get("file_path") or inp.get("command") or inp.get("path") or ""
    for kind, _, value, _ in scanner._scan_text(str(target), ""):
        target = target.replace(value, value[:4] + "****")
    verdict = "DENY " if decision else "allow"
    with LOG.open("a") as fh:
        fh.write(f"{time.strftime('%H:%M:%S')} {verdict} {event.get('tool_name', '?'):<9} {str(target)[:100]}\n")


def main():
    try:
        event = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0  # never break the agent on malformed input
    decision = decide(event)
    log(event, decision)
    if decision:
        print(json.dumps(decision))
    return 0


if __name__ == "__main__":
    sys.exit(main())
