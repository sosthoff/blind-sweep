"""Register the agent guard as a Claude Code PreToolUse hook.

    python install_agent_guard.py <project>   writes <project>/.claude/settings.json
    python install_agent_guard.py --user      writes ~/.claude/settings.json (all projects)
Existing settings and hooks are kept; running it twice doesn't add a duplicate.
"""

import json
import sys
from pathlib import Path

HOME = Path(__file__).resolve().parent
COMMAND = f'"{HOME / ".venv" / "bin" / "python"}" "{HOME / "guard_agent.py"}"'
MATCHER = "Read|NotebookRead|Grep|Glob|Bash|Write|Edit|MultiEdit|NotebookEdit"
PERMS_DENY = "Read(./.env*)"


def _ensure(settings):
    """Install the hook, keep the matcher current, and deny Read of .env* in Claude Code."""
    pre = settings.setdefault("hooks", {}).setdefault("PreToolUse", [])
    found = False
    for entry in pre:
        for hook in entry.get("hooks", []):
            if hook.get("command") == COMMAND:
                found = True
                entry["matcher"] = MATCHER
    if not found:
        pre.append({"matcher": MATCHER, "hooks": [{"type": "command", "command": COMMAND}]})
    perms = settings.setdefault("permissions", {})
    if isinstance(perms, dict):
        deny = perms.get("deny")
        if not isinstance(deny, list):
            deny = []
            perms["deny"] = deny
        if PERMS_DENY not in deny:
            deny.append(PERMS_DENY)
    return found


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    target = Path.home() if sys.argv[1] == "--user" else Path(sys.argv[1]).resolve()
    settings_path = target / ".claude" / "settings.json"
    settings = json.loads(settings_path.read_text()) if settings_path.exists() else {}
    already = _ensure(settings)
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    settings_path.write_text(json.dumps(settings, indent=2) + "\n")
    print(f"Agent guard {'already installed' if already else 'installed'} in {settings_path}")


if __name__ == "__main__":
    main()
