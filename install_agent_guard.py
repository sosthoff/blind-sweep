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
MATCHER = "Read|NotebookRead|Grep|Bash|Write|Edit|MultiEdit|NotebookEdit"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    target = Path.home() if sys.argv[1] == "--user" else Path(sys.argv[1]).resolve()
    settings_path = target / ".claude" / "settings.json"
    settings = json.loads(settings_path.read_text()) if settings_path.exists() else {}
    pre = settings.setdefault("hooks", {}).setdefault("PreToolUse", [])
    if any(h.get("command") == COMMAND for entry in pre for h in entry.get("hooks", [])):
        print(f"Agent guard already installed in {settings_path}")
        return
    pre.append({"matcher": MATCHER, "hooks": [{"type": "command", "command": COMMAND}]})
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    settings_path.write_text(json.dumps(settings, indent=2) + "\n")
    print(f"Agent guard installed in {settings_path}")


if __name__ == "__main__":
    main()
