"""Build (or reset) the leaky demo workshop: a tiny app with planted FAKE secrets.

Secrets are generated randomly on every run, so no secret-looking string is ever
committed to the blind-sweep repo itself. Usage:  python demo/make_workshop.py [dir]
"""

import json
import random
import shutil
import string
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import keyservice  # noqa: E402

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "workshop")


def rnd(n, alphabet=string.ascii_letters + string.digits):
    return "".join(random.choice(alphabet) for _ in range(n))


def git(*args):
    subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True)


fake = {
    "xai": "xai-" + rnd(48),
    "github": "ghp_" + rnd(36),
    "stripe": "sk_test_" + rnd(24),
    "db_password": "Reindeer-" + rnd(10),
    "aws_old": "AKIA" + rnd(16, string.ascii_uppercase + string.digits),
    "slack": "xoxb-" + "-".join([rnd(11, string.digits), rnd(12, string.digits), rnd(24)]),
}

if ROOT.exists():
    shutil.rmtree(ROOT)
ROOT.mkdir(parents=True)
git("init", "-q", "-b", "main")
git("config", "user.email", "elf@northpole.test")
git("config", "user.name", "Workshop Elf")

# Commit 1: an AWS key that is later "removed" but lives on in git history.
(ROOT / "deploy.py").write_text(f'AWS_ACCESS_KEY_ID = "{fake["aws_old"]}"\n\nprint("deploying sleigh firmware...")\n')
git("add", ".")
git("commit", "-q", "-m", "Add sleigh deploy script")

(ROOT / "deploy.py").write_text('import os\n\nAWS_ACCESS_KEY_ID = os.environ.get("AWS_ACCESS_KEY_ID")\n\nprint("deploying sleigh firmware...")\n')
git("commit", "-q", "-am", "Move AWS key to env (oops, it's still in history)")

# Commit 2: the current, very leaky app.
(ROOT / "app.py").write_text(f'''"""Toy Tracker: tells the workshop which toys are ready."""
import json
import os

XAI_API_KEY = "{fake["xai"]}"
GITHUB_TOKEN = "{fake["github"]}"

# ${{VARS}} in config.json are filled from the environment
config = json.loads(os.path.expandvars(open("config.json").read()))


def main():
    checks = {{
        "grok": XAI_API_KEY.startswith("xai-"),
        "github": GITHUB_TOKEN.startswith("ghp_"),
        "database": not config["database"]["password"].startswith("${{"),
    }}
    for name, ok in checks.items():
        print(f"  {{name:<9}} {{'ok' if ok else 'MISSING'}}")
    print("Toy Tracker is", "running" if all(checks.values()) else "BROKEN")


if __name__ == "__main__":
    main()
''')
(ROOT / "config.json").write_text(json.dumps({
    "database": {"host": "db.northpole.internal", "user": "elves", "password": fake["db_password"]},
    "feature_flags": {"naughty_list_v2": True},
}, indent=2) + "\n")
(ROOT / ".env").write_text(f"STRIPE_SECRET_KEY={fake['stripe']}\nLOG_LEVEL=debug\n")
(ROOT / ".cursor").mkdir()
(ROOT / ".cursor" / "mcp.json").write_text(json.dumps({
    "mcpServers": {"slack": {"command": "npx", "args": ["-y", "slack-mcp"],
                             "env": {"SLACK_BOT_TOKEN": fake["slack"]}}},
}, indent=2) + "\n")
git("add", "-A")
git("commit", "-q", "-m", "Toy Tracker v1")

keyservice.register(fake.values())  # North Pole Cloud knows these keys as active
print(f"Leaky workshop ready at {ROOT}")
print("Planted: 6 fake secrets (5 in files, 1 only in git history).")
