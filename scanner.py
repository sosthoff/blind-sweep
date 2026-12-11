"""Local secret scanner. Raw values never leave this module's Finding objects;
everything meant for the model goes through Finding.public()."""

import hashlib
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

DETECTORS = [
    ("xAI API key", re.compile(r"xai-[A-Za-z0-9]{20,}")),
    ("OpenAI API key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Stripe secret key", re.compile(r"sk_(?:test|live)_[A-Za-z0-9]{16,}")),
    ("Slack bot token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{20,}")),
    ("Private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]
# key = "value" / key: "value" / KEY=value where the key name smells secret
ASSIGN = re.compile(
    r"""(?ix)["']?([A-Z0-9_]*(?:pass(?:word|wd)?|secret|token|api_?key|private_?key)[A-Z0-9_]*)["']?
        \s*[:=]\s*["']?([^"'\s,}]{8,})["']?""")
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__"}
PLACEHOLDER = re.compile(r"^\$\{?\w+\}?$|^os\.environ|^process\.env|^<.*>$")


@dataclass
class Finding:
    id: str
    kind: str
    path: str
    line: int
    value: str = field(repr=False)
    name_hint: str = ""
    commit: str = ""  # set when the secret only lives in git history

    @property
    def fingerprint(self):
        return hashlib.sha256(self.value.encode()).hexdigest()[:10]

    def redacted(self):
        # Known key formats have a public prefix (xai-, ghp_...); generic passwords show nothing.
        shown = 0 if self.kind.startswith("Hardcoded") or self.kind == "Private key" else 4
        return self.value[:shown] + "****" + f"({len(self.value)} chars)"

    def public(self):
        """The only view of a finding the model ever gets."""
        d = {"id": self.id, "kind": self.kind, "file": self.path, "line": self.line,
             "preview": self.redacted(), "fingerprint": self.fingerprint}
        if self.name_hint:
            d["variable_name_in_code"] = self.name_hint
        if self.commit:
            d["only_in_git_history"] = f"commit {self.commit[:7]}"
        return d


def _scan_text(text, path):
    hits = []
    for lineno, line in enumerate(text.splitlines(), 1):
        taken = set()
        for kind, rx in DETECTORS:
            for m in rx.finditer(line):
                hits.append((kind, lineno, m.group(0), _name_near(line, m.start())))
                taken.add(m.group(0))
        for m in ASSIGN.finditer(line):
            name, value = m.group(1), m.group(2)
            if value in taken or any(value in t or t in value for t in taken) or PLACEHOLDER.match(value):
                continue
            hits.append((f"Hardcoded {name.lower()}", lineno, value, name))
    return hits


def _name_near(line, pos):
    m = re.search(r"""["']?([A-Za-z_][A-Za-z0-9_]*)["']?\s*[:=]\s*["']?$""", line[:pos])
    return m.group(1) if m else ""


def scan(root):
    root = Path(root)
    findings, seen = [], set()

    def add(kind, path, line, value, name, commit=""):
        key = (path, value, bool(commit))
        if key in seen:
            return
        seen.add(key)
        findings.append(Finding(f"F{len(findings) + 1}", kind, path, line, value, name, commit))

    for p in sorted(root.rglob("*")):
        if not p.is_file() or SKIP_DIRS & set(p.relative_to(root).parts):
            continue
        try:
            text = p.read_text()
        except (UnicodeDecodeError, OSError):
            continue
        for kind, line, value, name in _scan_text(text, p):
            add(kind, str(p.relative_to(root)), line, value, name)

    current = {f.value for f in findings}
    for commit, path, line, kind, value, name in _scan_history(root):
        if value not in current:
            add(kind, path, line, value, name, commit)
    return findings


def _scan_history(root):
    """Secrets that were added in some commit but are gone from the working tree."""
    if not (Path(root) / ".git").exists():
        return []
    log = subprocess.run(["git", "log", "-p", "--all", "--no-color", "--format=COMMIT %H"],
                         cwd=root, capture_output=True, text=True).stdout
    out, commit, path = [], "", ""
    for raw in log.splitlines():
        if raw.startswith("COMMIT "):
            commit = raw[7:]
        elif raw.startswith("+++ b/"):
            path = raw[6:]
        elif raw.startswith("+") and not raw.startswith("+++"):
            for kind, _, value, name in _scan_text(raw[1:], path):
                out.append((commit, path, 0, kind, value, name))
    return out
