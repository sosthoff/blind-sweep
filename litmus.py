"""Litmus receipts: independent oracles beside what a tool claims.

Rows match the agentrun JSONL schema and are appended to runs/steps.jsonl:
  run_id, task, agent, step, ts, modality, evidence_text, action, decision,
  expected, outcome, meta

Decisions:
  pass       oracle agrees with a successful tool
  misjudged  tool said ok, oracle failed (flag for a human)
  misread    the final claim contradicts ground-truth counts
  fail       tool reported failure and the oracle agrees the world is not there
"""

import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import scanner

FIELDS = (
    "run_id", "task", "agent", "step", "ts", "modality", "evidence_text",
    "action", "decision", "expected", "outcome", "meta",
)
JUDGED = {"fix_finding", "rotate_secret", "rescan"}


def log_path(path=None):
    if path:
        return Path(path)
    override = os.environ.get("LITMUS_LOG")
    if override:
        return Path(override)
    return Path(__file__).resolve().parent / "runs" / "steps.jsonl"


def append(row, path=None):
    dest = log_path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    out = {k: row.get(k) for k in FIELDS}
    with dest.open("a") as fh:
        fh.write(json.dumps(out, default=str) + "\n")
    return out


def read_rows(path=None):
    dest = log_path(path)
    if not dest.exists():
        return []
    rows = []
    for line in dest.read_text().splitlines():
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def parse_env_text(text):
    """Parse `op environment read` output. Values stay with the caller; do not log them."""
    values = {}
    for line in (text or "").splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        if key.lower().startswith("export "):
            key = key[7:].strip()
        if not key:
            continue
        values[key] = val.strip().strip('"').strip("'")
    return values


def holds_new_value(names, values, name, old_value):
    """True when `name` is in the vault and is not still the leaked value.

    A listed name with no readable value (concealed, or `export NAME=`) counts as stored.
    A readable value equal to the old secret does not.
    """
    listed = name in names
    if name not in values:
        return listed
    got = values.get(name)
    if got is None or got == "":
        return True
    return got != old_value


def vault_snapshot(environment):
    """Return (names, values). values is empty when `op environment read` is unavailable.

    Values stay in this process. Callers must not log, print, or return them.
    """
    listed = subprocess.run(
        ["op", "environment", "secret", "list", environment, "--format=json"],
        capture_output=True, text=True,
    )
    names = []
    if listed.returncode == 0:
        try:
            data = json.loads(listed.stdout)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, list):
            names = [item.get("name") for item in data if isinstance(item, dict) and item.get("name")]
    read = subprocess.run(
        ["op", "environment", "read", environment],
        capture_output=True, text=True,
    )
    values = parse_env_text(read.stdout) if read.returncode == 0 else {}
    return names, values


def _file_clean(root, finding):
    path = Path(root) / finding.path
    if not path.is_file():
        return True
    try:
        text = path.read_text()
    except (UnicodeDecodeError, OSError):
        return False
    if finding.value and finding.value in text:
        return False
    hits = scanner._scan_text(text, finding.path)
    return not any(value == finding.value for _, _, value, _ in hits)


def oracle_fix(root, environment, finding, env_var_name):
    """Env var is in the vault list and a rescan of the file is clean."""
    if finding is None or finding.kind == "Private key":
        return False, "in vault + file clean", "private key is not auto-fixed", {
            "in_vault": False, "file_clean": False,
        }
    names, _values = vault_snapshot(environment)
    in_vault = env_var_name in names
    clean = _file_clean(root, finding)
    if in_vault and clean:
        actual = "in vault + file clean"
    elif not in_vault and not clean:
        actual = "missing from vault; file still dirty"
    elif not in_vault:
        actual = "missing from vault"
    else:
        actual = "file still dirty"
    return in_vault and clean, "in vault + file clean", actual, {
        "in_vault": in_vault, "file_clean": clean,
    }


def key_status(value, keyservice_url):
    req = urllib.request.Request(
        f"{keyservice_url}/check",
        headers={"Authorization": f"Bearer {value}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, OSError):
        return 0


def _new_in_vault(environment, name, old_value):
    names, values = vault_snapshot(environment)
    return holds_new_value(names, values, name, old_value)


def oracle_rotate(environment, old_value, env_var_name, keyservice_url):
    """Old key answers 401 and the replacement is stored under env_var_name."""
    status = key_status(old_value, keyservice_url) if old_value else 0
    in_vault = _new_in_vault(environment, env_var_name, old_value) if env_var_name else False
    ok = status == 401 and in_vault
    if status == 401 and in_vault:
        actual = "401"
    elif status != 401:
        actual = str(status)
    else:
        actual = f"{status}; new key missing from vault"
    return ok, "401", actual, {"old_status": status, "new_in_vault": in_vault}


def oracle_rescan(root):
    left = [f for f in scanner.scan(root) if not f.commit]
    n = len(left)
    return n == 0, "0", str(n), {"remaining": n}


def tool_said_ok(action, result):
    if not isinstance(result, dict):
        return isinstance(result, list)
    if result.get("error"):
        return False
    if action == "rescan":
        reported = result.get("remaining_in_working_tree")
        return isinstance(reported, list) and len(reported) == 0
    if action in {"fix_finding", "rotate_secret"}:
        return result.get("ok") is True
    if result.get("ok") is False:
        return False
    return True


def decide(action, tool_ok, oracle_ok):
    if action not in JUDGED:
        return "pass" if tool_ok else "fail"
    if tool_ok and oracle_ok:
        return "pass"
    if tool_ok and not oracle_ok:
        return "misjudged"
    if oracle_ok:
        return "pass"
    return "fail"


def record_tool(*, run_id, step, action, model_expected, result, oracle, finding_id="", file=""):
    """oracle is (ok, expected, actual, detail) or None for unjudged tools."""
    tool_ok = tool_said_ok(action, result)
    if oracle is None:
        oracle_ok = tool_ok
        expected = model_expected or "ok"
        actual = "ok" if tool_ok else "error"
        detail = {}
    else:
        oracle_ok, expected, actual, detail = oracle
    decision = decide(action, tool_ok, oracle_ok)
    evidence = f"expected {expected}, got {actual}"
    row = {
        "run_id": run_id,
        "task": "sweep",
        "agent": "security-elf",
        "step": step,
        "ts": _now(),
        "modality": "tool",
        "evidence_text": evidence,
        "action": action,
        "decision": decision,
        "expected": expected,
        "outcome": actual,
        "meta": {
            "model_expected": model_expected,
            "oracle_expected": expected,
            "oracle_actual": actual,
            "tool_ok": tool_ok,
            "oracle_ok": oracle_ok,
            "detail": detail,
            "finding_id": finding_id or "",
            "file": file or "",
        },
    }
    return append(row)


def claims_conflict(report, truth):
    """True when the final writeup states a count the ground truth contradicts."""
    if not report:
        return False
    patterns = (
        (re.compile(r"secrets seen by grok[^\n\d]{0,12}(\d+)", re.I), "leaks"),
        (re.compile(r"left in (?:the )?(?:files|working tree)[^\n\d]{0,12}(\d+)", re.I), "left"),
        (re.compile(r"(\d+)[ \t]+left in (?:the )?(?:files|working tree)", re.I), "left"),
        (re.compile(r"moved to 1password[^\n\d]{0,12}(\d+)", re.I), "moved"),
        (re.compile(r"rotated(?:[ \t]*\([^)\n]*\))?[ \t]*[:=][ \t]*(\d+)", re.I), "rotated"),
        (re.compile(r"(\d+)[ \t]+keys?[ \t]+rotated", re.I), "rotated"),
    )
    for rx, key in patterns:
        if key not in truth:
            continue
        match = rx.search(report)
        if match and int(match.group(1)) != int(truth[key]):
            return True
    if truth.get("leaks") and re.search(r"(no|zero|0) secrets seen", report, re.I):
        return True
    if truth.get("left") and re.search(
        r"(working tree is clean|no secrets left|nothing left|0 secrets? left)", report, re.I
    ):
        return True
    return False


def record_claims(*, run_id, step, report, truth, conflict):
    decision = "misread" if conflict else "pass"
    expected = "report matches ground truth"
    actual = "contradicts ground truth" if conflict else "matches ground truth"
    row = {
        "run_id": run_id,
        "task": "sweep",
        "agent": "security-elf",
        "step": step,
        "ts": _now(),
        "modality": "report",
        "evidence_text": f"expected {expected}, got {actual}",
        "action": "claims_vs_receipts",
        "decision": decision,
        "expected": expected,
        "outcome": actual,
        "meta": {
            "oracle_expected": expected,
            "oracle_actual": actual,
            "ground_truth": truth,
            "wire_secrets_seen": truth.get("leaks", 0),
            "misread": conflict,
            "model_expected": "",
            "tool_ok": not conflict,
            "oracle_ok": not conflict,
        },
    }
    return append(row)
