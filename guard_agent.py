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
# printenv, git show/log/diff, echo $VAR, and /proc/self/environ always dump secrets.
# python/node/ruby/perl are dumps too, except `op run -- python app.py` (see command_dumps).
DUMP_CMDS = re.compile(
    r"""(?ix)\bprintenv\b
      | (?:^|[\s;&|(])(?:env|export\s+-p|set)\s*(?:$|[;&|>])
      | \bgit\s+(?:show|log|diff)\b
      | echo.*\$
      | /proc/self/environ
      | \bop\s+(?:read|item\s+get|environment\s+secret\s+get)\b
      | --reveal\b
      | \bsecurity\s+find-(?:generic|internet)-password\b.*\s-w\b""")
INTERP = re.compile(r"\b(?:python\d*|node|ruby|perl)\b", re.I)
INTERP_DUMP = re.compile(r"(?i)(\s-[ce]\b|\benviron\b|/proc/self/environ|\.env\b|process\.env)")
SAFE_SCRIPT = re.compile(
    r"""(?ix)^\s*(?:[\w./-]+/)?(?:python\d*|node|ruby|perl)\s+[\w./-]+(?:\s+[^\s-][\w./=-]*)*\s*$""")
READERS = re.compile(
    r"\b(cat|less|more|head|tail|bat|grep|rg|awk|sed|cp|mv|scp|curl|base64|xxd|strings|source|\.|python\d*|node|ruby|perl)\b")
DOTENV_EXCLUDE = re.compile(r"!\S*\.env\*")


def command_dumps(cmd, under_op_run=False):
    """True when a shell command would put secret values into the agent's context."""
    if not cmd:
        return False
    if DUMP_CMDS.search(cmd):
        return True
    if not INTERP.search(cmd):
        return False
    if INTERP_DUMP.search(cmd):
        return True
    if under_op_run and SAFE_SCRIPT.match(cmd.strip()):
        return False  # op run -- python app.py
    return True


def _excludes_dotenv(inp):
    spec = " ".join(str(inp.get(k) or "") for k in ("glob", "pattern"))
    return bool(DOTENV_EXCLUDE.search(spec))


def _directory_search(path, cwd):
    if not path or str(path).strip() in {".", "./"}:
        return True
    p = Path(path)
    if not p.is_absolute():
        p = Path(cwd) / p
    if p.is_dir():
        return True
    if p.is_file():
        return False
    return str(path).endswith(("/", os.sep)) or p.suffix == ""


def decide(event):
    tool, inp = event.get("tool_name", ""), event.get("tool_input", {}) or {}
    cwd = event.get("cwd") or os.getcwd()

    if tool in {"Read", "NotebookRead"}:
        path = inp.get("file_path", "") or inp.get("notebook_path", "")
        if SECRET_FILE.search(path):
            return deny(f"{Path(path).name} holds secrets. Don't read it; run the program with "
                        "`op run --environment <id> -- <command>` so secrets arrive as env vars.")
    if tool in {"Grep", "Glob"}:
        target = " ".join(str(inp.get(k) or "") for k in ("path", "glob", "pattern", "target_directory"))
        if SECRET_FILE.search(target):
            return deny("Searching secret files is blocked. Reference env var names instead of values.")
        path = inp.get("path") or inp.get("target_directory") or ""
        if _directory_search(path, cwd) and not _excludes_dotenv(inp):
            return deny("Searching a directory is blocked unless the glob excludes .env* "
                        '(for example glob "!**/.env*").')
    if tool == "Bash":
        cmd = inp.get("command", "")
        chunks = re.split(r"\s--\s", cmd, maxsplit=1)
        under = re.match(r"\s*op\s+run\b", cmd) is not None
        inner = chunks[-1] if under and len(chunks) == 2 else cmd
        if under and len(chunks) == 2 and not command_dumps(inner, under_op_run=True):
            return None  # op run is the sanctioned way to use secrets
        if command_dumps(cmd) or command_dumps(inner) or (SECRET_FILE.search(cmd) and READERS.search(cmd)):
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


def _notify_deny(event):
    try:
        import grokbot_notify
    except Exception:
        return
    inp = event.get("tool_input", {}) or {}
    file_path = inp.get("file_path") or inp.get("notebook_path") or ""
    grokbot_notify.notify({
        "event": "agent_guard_deny",
        "file": Path(file_path).name if file_path else "",
        "kind": event.get("tool_name") or "",
        "outcome": "deny",
    })


def main():
    try:
        event = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0  # never break the agent on malformed input
    decision = decide(event)
    log(event, decision)
    if decision:
        _notify_deny(event)
        print(json.dumps(decision))
    return 0


if __name__ == "__main__":
    sys.exit(main())
