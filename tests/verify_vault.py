"""Checks that Vault.put updates a 1Password secret in place instead of adding duplicate copies.
No network, no 1Password account: a fake `op` stands in.

    python3 tests/verify_vault.py
"""

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import fixer  # noqa: E402
import scanner  # noqa: E402

# Behaves like 1Password Environments: secrets are addressed only by name, `create` happily adds a
# second copy of an existing name, and `edit` refuses a name that is missing or duplicated.
FAKE_OP = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
store = Path(os.environ["FAKE_OP_STORE"])
data = json.loads(store.read_text()) if store.exists() else []
args = sys.argv[1:]
if len(args) >= 4 and args[:2] == ["environment", "secret"] and args[2] in {"create", "edit"}:
    value = json.loads(sys.stdin.read() or "{}").get("value", "")
    hits = [s for s in data if s["name"] == args[3]]
    if args[2] == "create":
        data.append({"name": args[3], "value": value})
    elif not hits:
        sys.exit(sys.stderr.write("[ERROR] no secret with the provided name was found in the Environment\n") and 1)
    elif len(hits) > 1:
        sys.exit(sys.stderr.write("[ERROR] the provided secret name matches more than one secret in the Environment\n") and 1)
    else:
        hits[0]["value"] = value
    store.write_text(json.dumps(data))
    sys.exit(0)
sys.exit(sys.stderr.write("fake op: unexpected\n") and 1)
'''


def check(cond, label):
    if not cond:
        raise SystemExit("FAIL " + label)
    print("ok", label)


def main():
    tmp = Path(tempfile.mkdtemp(prefix="blind-sweep-vault-"))
    (tmp / "op").write_text(FAKE_OP)
    (tmp / "op").chmod(0o755)
    os.environ["PATH"] = str(tmp) + os.pathsep + os.environ.get("PATH", "")
    store = tmp / "store.json"
    os.environ["FAKE_OP_STORE"] = str(store)
    names = lambda: [s["name"] for s in json.loads(store.read_text())] if store.exists() else []
    fp = scanner.fingerprint_of

    vault = fixer.Vault("test-env")
    vault.put("A", "v1", fp("v1"))
    check(names() == ["A"], "first put creates the name")
    vault.put("A", "v2", fp("v2"), force=True)
    check(names() == ["A"], "rotating a name updates it in place")
    fixer.Vault("test-env").put("A", "v3", fp("v3"))
    check(names() == ["A"], "a later run updates the name instead of adding a copy")
    check(json.loads(store.read_text())[0]["value"] == "v3", "the update wrote the new value")

    store.write_text(json.dumps([{"name": "B", "value": "x"}, {"name": "B", "value": "y"}]))
    try:
        fixer.Vault("test-env").put("B", "z", fp("z"))
        raised = ""
    except RuntimeError as e:
        raised = str(e)
    check("more than once" in raised and "1Password app" in raised, "a duplicated name fails with a clear fix")
    check(names() == ["B", "B"], "a duplicated name gets no third copy")
    print("all vault checks passed")


if __name__ == "__main__":
    main()
