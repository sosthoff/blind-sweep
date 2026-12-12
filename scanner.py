"""Local secret scanner. Raw values never leave this module's Finding objects;
everything meant for the model goes through Finding.public()."""

import hashlib
import hmac
import math
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

# Per-process salt so fingerprints are not a bare SHA-256 a rainbow table can invert.
_FINGERPRINT_SALT = os.urandom(32)

# Regex for known key formats
DETECTORS = [
    ("xAI API key", re.compile(r"xai-[A-Za-z0-9]{20,}")),
    # (?<![A-Za-z0-9]) so "risk-assessment-..." is not read as an sk- key.
    ("OpenAI API key", re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Stripe secret key", re.compile(r"sk_(?:test|live)_[A-Za-z0-9]{16,}")),
    ("Slack bot token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{20,}")),
    ("Private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]
# name = "value" / name: "value" / NAME=value; the name and value are vetted by _looks_secret
ASSIGN = re.compile(r"""["']?([A-Za-z_][A-Za-z0-9_.-]*)["']?\s*[:=]\s*(["']?)([^"'\s,;}]{8,})\2""")
SECRET_WORDS = {"password", "passwd", "pwd", "secret", "token", "apikey", "privatekey", "accesskey",
                "clientsecret", "authtoken", "bearer", "credentials"}
NOT_SECRET_SUFFIX = {"path", "file", "name", "url", "uri", "id", "env", "type", "length", "len", "field",
                     "header", "key_id", "prompt", "hint", "label", "placeholder", "policy", "min", "max",
                     "ttl", "expiry"}
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", "dist", "build", "vendor"}
SKIP_FILES = re.compile(r"(\.min\.(js|css)|\.d\.ts|\.map|\.lock|-lock\.json|-lock\.yaml|\.svg)$")
REFERENCE = re.compile(r"^[$%<{]|secrets\.|env\.|environ|getenv|process\.|\(|\)|^(true|false|null|none)$", re.I)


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
        return fingerprint_of(self.value)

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


def fingerprint_of(value):
    """HMAC-SHA256 with the process salt, truncated. Not a stable password hash."""
    return hmac.new(_FINGERPRINT_SALT, value.encode(), hashlib.sha256).hexdigest()[:10]


def _scan_text(text, path):
    hits = []
    for lineno, line in enumerate(text.splitlines(), 1):
        taken = set()
        for kind, rx in DETECTORS:
            for m in rx.finditer(line):
                hits.append((kind, lineno, m.group(0), _name_near(line, m.start())))
                taken.add(m.group(0))
        for m in ASSIGN.finditer(line):
            name, value = m.group(1), m.group(3)
            if any(value in t or t in value for t in taken) or not _looks_secret(name, value):
                continue
            hits.append((f"Hardcoded {name.split('.')[-1].lower()}", lineno, value, name.split(".")[-1]))
    return hits


def _words(name):
    """api_key / apiKey / API-KEY -> ['api', 'key']"""
    return [w.lower() for w in re.findall(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])", name.split(".")[-1])]


def _looks_secret(name, value):
    words = _words(name)
    joined = ["".join(words[i:j]) for i in range(len(words)) for j in range(i + 1, len(words) + 1)]
    if not SECRET_WORDS & set(joined + words):
        return False
    if words and (words[-1] in NOT_SECRET_SUFFIX or "_".join(words[-2:]) in NOT_SECRET_SUFFIX):
        return False
    if REFERENCE.search(value) or "/" in value or " " in value:
        return False
    return _entropy(value) >= 3.0 and len(set(_classes(value))) >= 2


def _classes(v):
    return ["l" if c.islower() else "u" if c.isupper() else "d" if c.isdigit() else "s" for c in v]


def _entropy(v):
    return -sum(v.count(c) / len(v) * math.log2(v.count(c) / len(v)) for c in set(v))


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
        if not p.is_file() or SKIP_DIRS & set(p.relative_to(root).parts) or SKIP_FILES.search(p.name):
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
        elif raw.startswith("+") and not raw.startswith("+++") and not SKIP_FILES.search(path):
            for kind, _, value, name in _scan_text(raw[1:], path):
                out.append((commit, path, 0, kind, value, name))
    return out
