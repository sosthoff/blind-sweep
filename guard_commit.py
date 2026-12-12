"""Commit guard: a pre-commit hook that heals commits containing secrets.

For every staged file it scans the staged content. Each secret is moved into the
1Password Environment configured with `git config blindsweep.vault <id>`, the file
is rewritten to read an env var, and the fix is re-staged. With
`git config blindsweep.mode block` it refuses the commit instead.
Bypass (not recommended): git commit --no-verify
"""

import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixer  # noqa: E402
import grokbot_notify  # noqa: E402
import scanner  # noqa: E402

RED, GREEN, YELLOW, DIM, OFF = "\033[31m", "\033[32m", "\033[33m", "\033[2m", "\033[0m"


def git(*args, check=True):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=check).stdout


def env_name(f):
    """Deterministic env var name: the code's own name if it has one, else from the kind."""
    hint = re.sub(r"[^A-Za-z0-9]+", "_", f.name_hint).strip("_").upper()
    if hint and hint not in {"PASSWORD", "TOKEN", "SECRET", "API_KEY", "KEY"}:
        name = hint
    else:
        stem = re.sub(r"[^A-Za-z0-9]+", "_", Path(f.path).stem).strip("_").upper()
        name = f"{stem}_{hint or re.sub(r'[^A-Za-z0-9]+', '_', f.kind).upper()}"
    return name if fixer.NAME_RX.match(name) else "_" + name


def main():
    root = git("rev-parse", "--show-toplevel").strip()
    mode = git("config", "blindsweep.mode", check=False).strip() or "fix"
    vault_env = git("config", "blindsweep.vault", check=False).strip()
    staged = [p for p in git("diff", "--cached", "--name-only", "--diff-filter=ACM", "-z").split("\0") if p]

    findings = []
    for path in staged:
        try:
            text = git("show", f":{path}")
        except (subprocess.CalledProcessError, UnicodeDecodeError):
            continue
        for kind, line, value, name in scanner._scan_text(text, path):
            findings.append(scanner.Finding(f"C{len(findings) + 1}", kind, path, line, value, name))
    if not findings:
        return 0

    print(f"{YELLOW}🧝 Blind Sweep commit guard: {len(findings)} secret(s) in staged changes{OFF}")
    for f in findings:
        print(f"   {f.path}:{f.line}  {f.kind}  {f.redacted()}")

    if mode == "block" or not vault_env:
        if not vault_env:
            print(f"{DIM}   (no vault set: git config --global blindsweep.vault <1Password Environment ID>){OFF}")
        print(f"{RED}✋ Commit blocked. Move these to 1Password and reference env vars instead.{OFF}")
        return 1

    # Only auto-fix files whose working copy equals what is staged (no partial staging).
    for f in findings:
        if git("diff", "--name-only", "--", f.path).strip():
            print(f"{RED}✋ {f.path} has unstaged edits too; stage or stash them, then commit again.{OFF}")
            return 1

    vault = fixer.Vault(vault_env)
    blocked_key = False
    for f in findings:
        if f.kind == "Private key":
            print(f"{RED}✋ {f.path}:{f.line} private key is not auto-fixed "
                  f"(the key body would be left behind).{OFF}")
            grokbot_notify.notify({
                "event": "commit_guard_fix",
                "repo": os.path.basename(root),
                "file": f.path,
                "kind": f.kind,
                "fingerprint": f.fingerprint,
                "outcome": "blocked",
            })
            blocked_key = True
            continue
        name = env_name(f)
        try:
            vault.put(name, f.value, f.fingerprint)
            done = fixer.rewrite(root, f, name)
        except Exception as e:  # never echo the value
            print(f"{RED}✋ Could not fix {f.path}: {type(e).__name__}. Commit blocked.{OFF}")
            return 1
        ignored = subprocess.run(["git", "check-ignore", "-q", f.path], cwd=root).returncode == 0
        if (Path(root) / f.path).exists() and not ignored:
            git("add", "--", f.path)
        if Path(root, ".gitignore").exists():
            git("add", ".gitignore")
        print(f"{GREEN}   🔐 {f.kind} → 1Password as {name}; {done}{OFF}")
        grokbot_notify.notify({
            "event": "commit_guard_fix",
            "repo": os.path.basename(root),
            "file": f.path,
            "kind": f.kind,
            "env_var": name,
            "fingerprint": f.fingerprint,
            "outcome": "fixed",
        })

    if blocked_key:
        print(f"{RED}✋ Commit blocked. Rotate private keys by hand; the body is still in the file.{OFF}")
        return 1

    print(f"{GREEN}✅ Commit healed: no secrets will be committed. Run your app with op run.{OFF}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
