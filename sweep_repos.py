"""Santa's naughty list: scan every GitHub repo you own for leaked secrets.

    python sweep_repos.py [owner] [--limit 30]                    # report only, no Grok needed
    op run --environment <grok-env> -- python sweep_repos.py --fix owner/repo --vault <env> [--open-pr]

Report mode clones (or updates) each repo into ~/.blind-sweep/repos and scans the working tree
and git history locally. Only redacted findings are printed.
--fix runs the Security Elf on one repo on a new branch and commits the result;
--open-pr also pushes the branch and opens a pull request with the elf's report.
"""

import argparse
import json
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import scanner

CACHE = Path.home() / ".blind-sweep" / "repos"


def sh(*args, cwd=None, check=True):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, check=check).stdout


def checkout(name_with_owner):
    dest = CACHE / name_with_owner.replace("/", "__")
    if dest.exists():
        sh("git", "fetch", "-q", "--all", cwd=dest, check=False)
        sh("git", "pull", "-q", "--ff-only", cwd=dest, check=False)
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        sh("gh", "repo", "clone", name_with_owner, str(dest), "--", "-q")
    return dest


def report(owner, limit, max_mb):
    args = ["gh", "repo", "list", *([owner] if owner else []), "--limit", str(limit),
            "--json", "nameWithOwner,isPrivate,isArchived,diskUsage,isFork"]
    try:
        raw = sh(*args)
    except FileNotFoundError:
        sys.exit("GitHub CLI (gh) is not installed. Install gh and run 'gh auth login' to scan GitHub repos.")
    except subprocess.CalledProcessError as e:
        detail = (e.stderr or e.stdout or "").strip()
        hint = "Run 'gh auth login' first, then re-run sweep_repos.py."
        sys.exit(f"GitHub CLI (gh) failed (exit {e.returncode}). {hint}" + (f"\n{detail}" if detail else ""))
    repos = [r for r in json.loads(raw) if not r["isArchived"] and not r["isFork"]]
    print(f"🎅 Checking {len(repos)} repo(s) for leaked secrets...\n")
    rows = []
    for r in repos:
        name = r["nameWithOwner"]
        if r["diskUsage"] > max_mb * 1024:
            print(f"   skip {name} ({r['diskUsage'] // 1024} MB)")
            continue
        try:
            findings = scanner.scan(checkout(name))
        except subprocess.CalledProcessError:
            print(f"   skip {name} (clone failed)")
            continue
        live = [f for f in findings if not f.commit]
        hist = [f for f in findings if f.commit]
        rows.append((name, r["isPrivate"], live, hist))
        print(f"   {'😈' if findings else '😇'} {name}: {len(live)} in files, {len(hist)} in history")

    rows.sort(key=lambda x: (len(x[2]) * 3 + len(x[3])), reverse=True)
    naughty = [x for x in rows if x[2] or x[3]]
    print(f"\n📜 Naughty list: {len(naughty)} of {len(rows)} repo(s) leak secrets")
    for name, private, live, hist in naughty:
        kinds = Counter(f.kind for f in live + hist)
        vis = "private" if private else "PUBLIC"
        print(f"\n😈 {name} ({vis})")
        print("   " + ", ".join(f"{n}× {k}" for k, n in kinds.most_common()))
        for f in (live + hist)[:6]:
            where = f"history {f.commit[:7]}" if f.commit else f"line {f.line}"
            print(f"     {f.path} ({where}): {f.kind} {f.redacted()}")
    if naughty:
        print(f"\nFix one: op run --environment <grok-env> -- python sweep_repos.py "
              f"--fix {naughty[0][0]} --vault <env> --open-pr")


def fix(name_with_owner, vault, open_pr, dry_run):
    import sweep  # needs XAI_API_KEY; imported late so report mode works without it
    repo = checkout(name_with_owner)
    branch = f"blind-sweep/fix-{time.strftime('%Y%m%d-%H%M%S')}"
    sh("git", "checkout", "-q", "-b", branch, cwd=repo)
    elf, text = sweep.run_sweep(str(repo), vault, dry_run)
    if not sh("git", "status", "--porcelain", cwd=repo).strip():
        print("Nothing to commit.")
        return
    sh("git", "add", "-A", cwd=repo)
    sh("git", "commit", "-q", "-m", "Move leaked secrets to 1Password (Blind Sweep)\n\n"
       f"{len(elf.fixed)} secret(s) now read from env vars; {len(elf.rotated)} rotated.", cwd=repo)
    body = (f"## 🧝 Blind Sweep\n\n{text}\n\n---\n"
            f"- moved to 1Password: {len(elf.fixed)}\n- rotated: {len(elf.rotated)}\n"
            f"- still needs a human: {len(elf.rotate)}\n- secrets seen by Grok: {elf.leaks()}\n\n"
            "Run the app with `op run --environment <id> -- <command>`.")
    if not open_pr:
        print(f"\nCommitted on branch {branch} in {repo}. Re-run with --open-pr to push and open a PR.")
        return
    sh("git", "push", "-q", "-u", "origin", branch, cwd=repo)
    url = sh("gh", "pr", "create", "--title", "🧝 Move leaked secrets to 1Password",
             "--body", body, "--head", branch, cwd=repo).strip()
    print(f"\nPull request: {url}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("owner", nargs="?", help="GitHub user or org (default: you)")
    ap.add_argument("--limit", type=int, default=30)
    ap.add_argument("--max-mb", type=int, default=200, help="skip repos bigger than this")
    ap.add_argument("--fix", metavar="OWNER/REPO")
    ap.add_argument("--vault", help="1Password Environment for --fix")
    ap.add_argument("--open-pr", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="--fix without writing to 1Password")
    a = ap.parse_args()
    if a.fix:
        if not a.vault:
            sys.exit("--fix needs --vault <1Password Environment>")
        fix(a.fix, a.vault, a.open_pr, a.dry_run)
    else:
        report(a.owner, a.limit, a.max_mb)


if __name__ == "__main__":
    main()
