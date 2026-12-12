"""Local checks for the litmus / guard / scanner fixes. No network, no real secrets.

    python3 tests/verify_local.py
"""

import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "demo"))

import httpx

import fixer
import grokbot_notify
import keyservice
import litmus
import scanner
import sweep
from guard_agent import decide


def check(cond, label):
    if not cond:
        raise SystemExit("FAIL " + label)
    print("ok", label)


def main():
    tmp = Path(tempfile.mkdtemp(prefix="blind-sweep-verify-"))
    os.environ["LITMUS_LOG"] = str(tmp / "steps.jsonl")
    keyservice.STATE = tmp / "keys.json"
    keyservice.set_lying(False)

    scanner_checks()
    vault_checks()
    private_key_checks(tmp)
    guard_checks(tmp)
    install_checks(tmp)
    hook_checks(tmp)
    wire_checks(tmp)
    webhook_checks(tmp)
    litmus_checks(tmp)
    print("all checks passed")


def scanner_checks():
    phrase = "risk-assessment-framework-document-v2"
    check(scanner._scan_text(f"see {phrase} in the doc\n", "notes.md") == [], "sk- word boundary")
    key = "sk-" + ("b" * 24)
    hits = scanner._scan_text(f'openai = "{key}"\n', "a.py")
    check(any(kind == "OpenAI API key" for kind, _, _, _ in hits), "real sk- key still matches")
    noisy = "Ab3xY9qkLm2p"
    check(scanner._scan_text(f'token_ttl = "{noisy}"\n', "c.py") == [], "ttl is not a secret suffix")
    check(scanner._scan_text(f'api_key_expiry = "{noisy}"\n', "c.py") == [], "expiry is not a secret suffix")
    check(any(h[0].startswith("Hardcoded") for h in scanner._scan_text(f'api_key = "{noisy}"\n', "c.py")),
          "api_key assignment still matches")
    value = "sample-value"
    finding = scanner.Finding("F1", "x", "a.py", 1, value)
    plain = hashlib.sha256(value.encode()).hexdigest()[:10]
    salted = hmac.new(scanner._FINGERPRINT_SALT, value.encode(), hashlib.sha256).hexdigest()[:10]
    check(finding.fingerprint == salted == scanner.fingerprint_of(value), "fingerprint is HMAC-SHA256")
    check(finding.fingerprint != plain, "fingerprint is not bare SHA-256")


def vault_checks():
    vault = fixer.Vault("env", dry_run=True)
    fp = scanner.fingerprint_of("one")
    check("stored" in vault.put("A", "one", fp), "vault stores a name")
    check("already" in vault.put("A", "one", fp), "same fingerprint and name is a no-op")
    check("stored" in vault.put("B", "one", fp), "same fingerprint under another name is stored")
    check((fp, "A") in vault.stored and (fp, "B") in vault.stored, "stored is keyed by fingerprint and name")


def private_key_checks(tmp):
    root = tmp / "pem"
    root.mkdir()
    body = "QUJD" * 12
    text = "-----BEGIN RSA PRIVATE KEY-----\n" + body + "\n-----END RSA PRIVATE KEY-----\n"
    (root / "id_rsa").write_text(text)
    found = scanner.scan(root)
    check(any(f.kind == "Private key" for f in found), "private key header is found")
    elf = sweep.Sweep(str(root), fixer.Vault("env", dry_run=True))
    fid = next(f.id for f in elf.findings.values() if f.kind == "Private key")
    result = elf.fix_finding(fid, "IGNORED")
    check("error" in result and not elf.fixed, "sweep refuses to auto-fix a private key")
    check((root / "id_rsa").read_text() == text, "private key body is left untouched")
    try:
        fixer.rewrite(str(root), elf.findings[fid], "IGNORED")
    except RuntimeError:
        pass
    else:
        raise SystemExit("FAIL fixer.rewrite should refuse a private key")
    check((root / "id_rsa").read_text() == text, "rewrite did not strip the header only")
    print("ok private key is not auto-fixed")


def _bash(cmd):
    return decide({"tool_name": "Bash", "cwd": "/tmp", "tool_input": {"command": cmd}})


def guard_checks(tmp):
    denied = [
        "printenv",
        "printenv HOME",
        "echo $(printenv)",
        "git show HEAD:.env",
        "git log -p",
        "git diff",
        "python -c 'import os; print(os.environ)'",
        "node -e 'console.log(process.env)'",
        "ruby -e 'puts ENV'",
        "perl -e 'print $ENV{X}'",
        "echo $SECRET",
        "cat /proc/self/environ",
        "python app.py",
    ]
    for cmd in denied:
        check(_bash(cmd) is not None, "deny " + cmd.split()[0] + (" " + cmd.split()[1] if len(cmd.split()) > 1 else ""))
    check(_bash("op run --environment x -- python app.py") is None, "allow op run -- python app.py")
    check(_bash("git status") is None, "allow git status")
    check(_bash("echo hello") is None, "allow echo hello")
    check(decide({"tool_name": "Read", "tool_input": {"file_path": str(tmp / ".env")}}) is not None, "deny Read .env")
    check(decide({
        "tool_name": "Grep", "cwd": str(tmp),
        "tool_input": {"path": str(tmp), "pattern": "API"},
    }) is not None, "deny Grep on a directory")
    check(decide({
        "tool_name": "Grep", "cwd": str(tmp),
        "tool_input": {"path": str(tmp), "pattern": "API", "glob": "!**/.env*"},
    }) is None, "allow Grep when .env* is excluded")
    check(decide({
        "tool_name": "Glob", "cwd": str(tmp),
        "tool_input": {"path": str(tmp), "pattern": "**/*"},
    }) is not None, "deny Glob on a directory")
    check(decide({
        "tool_name": "Glob", "cwd": str(tmp),
        "tool_input": {"path": str(tmp), "pattern": "!**/.env*"},
    }) is None, "allow Glob when .env* is excluded")
    app = tmp / "app.py"
    app.write_text("print('hi')\n")
    check(decide({
        "tool_name": "Grep", "cwd": str(tmp),
        "tool_input": {"path": str(app), "pattern": "print"},
    }) is None, "allow Grep on one file")


def install_checks(tmp):
    project = tmp / "proj"
    project.mkdir()
    script = ROOT / "install_agent_guard.py"
    subprocess.run([sys.executable, str(script), str(project)], check=True, capture_output=True, text=True)
    subprocess.run([sys.executable, str(script), str(project)], check=True, capture_output=True, text=True)
    settings = json.loads((project / ".claude" / "settings.json").read_text())
    deny = settings["permissions"]["deny"]
    check(deny.count("Read(./.env*)") == 1, "permissions.deny Read(./.env*) once")
    hooks = settings["hooks"]["PreToolUse"]
    check(len(hooks) == 1 and "Glob" in hooks[0]["matcher"], "hook matcher includes Glob")


def hook_checks(tmp):
    counter = tmp / "counter"
    home = tmp / "home"
    py = home / ".venv" / "bin" / "python"
    py.parent.mkdir(parents=True)
    py.write_text("#!/bin/sh\nprintf x >> \"$COUNTER\"\nexit 0\n")
    py.chmod(0o755)
    hook_src = (ROOT / "hooks" / "pre-commit").read_text()
    repo = tmp / "repo"
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    repo_hook = repo / ".git" / "hooks" / "pre-commit"
    repo_hook.write_text(hook_src)
    repo_hook.chmod(0o755)
    link_dir = tmp / "link"
    link_dir.mkdir()
    link = link_dir / "pre-commit"
    link.symlink_to(repo_hook)
    env = {"COUNTER": str(counter), "BLIND_SWEEP_HOME": str(home), "PATH": os.environ.get("PATH", "/usr/bin")}
    subprocess.run(["bash", str(link)], cwd=repo, env=env, check=True, timeout=5)
    check(counter.read_text() == "x", "realpath stops the hook re-execing itself")

    counter.write_text("")
    chain = tmp / "chain"
    other = tmp / "other-hook"
    subprocess.run(["git", "init", "-q", "-b", "main", str(other)], check=True)
    (other / ".git" / "hooks").mkdir(parents=True, exist_ok=True)
    repo_hook2 = other / ".git" / "hooks" / "pre-commit"
    repo_hook2.write_text("#!/bin/sh\nprintf chained >> \"$CHAIN\"\n")
    repo_hook2.chmod(0o755)
    global_hook = tmp / "global-pre-commit"
    global_hook.write_text(hook_src)
    global_hook.chmod(0o755)
    env["CHAIN"] = str(chain)
    subprocess.run(["bash", str(global_hook)], cwd=other, env=env, check=True, timeout=5)
    check(counter.read_text() == "x" and chain.read_text() == "chained", "different repo hook still chains")


class _FakeReq:
    def __init__(self, content, headers=None, url="https://api.x.ai/v1/chat/completions"):
        self.content = content
        self.headers = headers or {}
        self.url = url


def wire_checks(tmp):
    root = tmp / "empty"
    root.mkdir()
    elf = sweep.Sweep(str(root), fixer.Vault("env", dry_run=True))
    raw_s, b64_s, hex_s = (os.urandom(12).hex() for _ in range(3))
    elf.all_values = {raw_s, b64_s, hex_s}
    elf.note_wire(_FakeReq(b'{"content":"redacted"}', headers={"Authorization": "Bearer local-test"}))
    check(elf.leaks() == 0, "clean request is 0 secrets on the wire")
    elf.note_wire(_FakeReq(raw_s.encode()))
    elf.note_wire(_FakeReq(base64.b64encode(b64_s.encode())))
    elf.note_wire(_FakeReq(hex_s.encode().hex().encode()))
    check(elf.leaks() == 3, "raw, base64, and hex secrets are seen on the wire")

    seen = {}

    def hook(request):
        seen["body"] = request.content

    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"ok": True}))
    client = httpx.Client(transport=transport, event_hooks={"request": [hook]})
    client.post("https://api.x.ai/v1/chat/completions", content=b"outbound-bytes")
    check(seen.get("body") == b"outbound-bytes", "httpx request hook sees outbound bytes")

    os.environ["XAI_API_KEY"] = "local-test"
    built = sweep.grok_client(elf)
    check(built.max_retries == 2, "OpenAI client max_retries is 2")
    timeout = built.timeout
    seconds = getattr(timeout, "read", timeout)
    check(seconds == 30 or seconds == 30.0, "OpenAI client timeout is 30")
    check(isinstance(built._client, httpx.Client), "OpenAI client uses httpx.Client")


def webhook_checks(tmp):
    os.environ.pop("GROK_BOT_WEBHOOK_URL", None)
    os.environ.pop("GROK_BOT_WEBHOOK_KEY", None)
    grokbot_notify.notify({"event": "sweep_complete", "value": "should-not-send"})

    box = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0) or 0)
            raw = self.rfile.read(n)
            box["body"] = raw
            box["auth"] = self.headers.get("Authorization")
            box["auto"] = self.headers.get("X-Automation-Key")
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    secret = os.urandom(8).hex()
    os.environ["GROK_BOT_WEBHOOK_URL"] = f"http://127.0.0.1:{srv.server_address[1]}/hook"
    os.environ["GROK_BOT_WEBHOOK_KEY"] = "wk-test"
    grokbot_notify.notify({
        "event": "litmus_misjudged",
        "repo": "workshop",
        "file": "app.py",
        "kind": "xAI API key",
        "env_var": "XAI_API_KEY",
        "fingerprint": "abc1234567",
        "outcome": "200",
        "litmus_verdict": "misjudged",
        "wire_secrets_seen": 0,
        "value": secret,
    })
    srv.shutdown()
    body = json.loads(box["body"])
    check(secret not in box["body"].decode(), "webhook body has no secret value")
    check("value" not in body, "webhook drops fields outside the allowlist")
    check(body["event"] == "litmus_misjudged" and body["wire_secrets_seen"] == 0, "webhook sends the redacted fields")
    check(box["auth"] == "Bearer wk-test" and box["auto"] == "wk-test", "webhook sends both auth headers")
    os.environ["GROK_BOT_WEBHOOK_URL"] = "http://127.0.0.1:1/nope"
    grokbot_notify.notify({"event": "sweep_complete"})
    check(True, "webhook failure does not raise")

    # Async webhook: returns immediately even on a slow endpoint and still sends redacted JSON
    async_box = {}
    delivered = threading.Event()

    class SlowHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            import time as _time
            _time.sleep(0.35)
            n = int(self.headers.get("Content-Length", 0) or 0)
            async_box["body"] = self.rfile.read(n)
            self.send_response(204)
            self.end_headers()
            delivered.set()

        def log_message(self, *args):
            pass

    slow_srv = ThreadingHTTPServer(("127.0.0.1", 0), SlowHandler)
    threading.Thread(target=slow_srv.serve_forever, daemon=True).start()
    os.environ["GROK_BOT_WEBHOOK_URL"] = f"http://127.0.0.1:{slow_srv.server_address[1]}/hook"
    os.environ["GROK_BOT_WEBHOOK_KEY"] = "wk-async"
    check(grokbot_notify.is_configured(), "is_configured true when url and key are set")
    import time
    t0 = time.monotonic()
    info = grokbot_notify.notify_async({"event": "sweep_complete", "repo": "workshop", "value": secret})
    elapsed = time.monotonic() - t0
    check(elapsed < 0.2, "notify_async returns immediately without blocking on slow endpoint")
    check(info == {"event": "sweep_complete", "configured": True, "sent": True}, "notify_async returns metadata")
    check(delivered.wait(timeout=3), "notify_async delivers payload in background")
    slow_srv.shutdown()
    check(secret not in async_box["body"].decode(), "notify_async strips secret values")

    os.environ.pop("GROK_BOT_WEBHOOK_URL", None)
    os.environ.pop("GROK_BOT_WEBHOOK_KEY", None)
    check(not grokbot_notify.is_configured(), "is_configured false when unset")
    unconf = grokbot_notify.notify_async({"event": "sweep_complete"})
    check(unconf == {"event": "sweep_complete", "configured": False, "sent": False},
          "notify_async reports unconfigured cleanly")


def _mock_op(tmp):
    shim = tmp / "bin"
    shim.mkdir(exist_ok=True)
    store = tmp / "op-store.json"
    (shim / "op").write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "store = Path(os.environ['MOCK_OP_STORE'])\n"
        "data = json.loads(store.read_text()) if store.exists() else {}\n"
        "args = sys.argv[1:]\n"
        "if len(args) >= 4 and args[:2] == ['environment', 'secret'] and args[2] in {'create', 'edit'}:\n"
        "    payload = json.loads(sys.stdin.read() or '{}')\n"
        "    data[args[3]] = payload.get('value', '')\n"
        "    store.write_text(json.dumps(data))\n"
        "    sys.exit(0)\n"
        "if args[:3] == ['environment', 'secret', 'list']:\n"
        "    sys.stdout.write(json.dumps([{'name': k} for k in data]))\n"
        "    sys.exit(0)\n"
        "if args[:2] == ['environment', 'read']:\n"
        "    for k, v in data.items():\n"
        "        sys.stdout.write(f'{k}={v}\\n')\n"
        "    sys.exit(0)\n"
        "sys.stderr.write('mock op: unexpected\\n')\n"
        "sys.exit(1)\n"
    )
    (shim / "op").chmod(0o755)
    os.environ["PATH"] = str(shim) + os.pathsep + os.environ.get("PATH", "")
    os.environ["MOCK_OP_STORE"] = str(store)
    return store


def _serve_keys():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), keyservice.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _status(url, key):
    import urllib.request
    req = urllib.request.Request(url + "/check", headers={"Authorization": "Bearer " + key})
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            return resp.status
    except Exception as e:
        return getattr(e, "code", 0)


def litmus_checks(tmp):
    store = _mock_op(tmp)
    srv = _serve_keys()
    sweep.KEYSERVICE = f"http://127.0.0.1:{srv.server_address[1]}"
    key = "xai-" + os.urandom(18).hex()
    keyservice.register([key])
    keyservice.set_lying(False)

    root = tmp / "app"
    root.mkdir()
    (root / "app.py").write_text(f'TOKEN = "{key}"\n')
    elf = sweep.Sweep(str(root), fixer.Vault("test-env", dry_run=False))
    fid = next(iter(elf.findings))
    fixed = elf.fix_finding(fid, "TOKEN")
    row = elf.record_receipt("fix_finding", {"finding_id": fid, "env_var_name": "TOKEN"}, fixed, "vault it")
    check(fixed.get("ok") is True and row["decision"] == "pass", "fix_finding oracle passes")
    check("TOKEN" in json.loads(store.read_text()), "env var landed in the vault")

    rotated = elf.rotate_secret(fid, "WRONG_NAME")
    names = list(json.loads(store.read_text()))
    check(rotated.get("env_var") == "TOKEN" and "WRONG_NAME" not in names, "rotate uses the vaulted name")
    check(_status(sweep.KEYSERVICE, key) == 401, "honest rotate revokes the old key")
    row = elf.record_receipt("rotate_secret", {"finding_id": fid, "env_var_name": "WRONG_NAME"}, rotated, "401")
    check(row["decision"] == "pass" and row["expected"] == "401" and row["outcome"] == "401",
          "rotate oracle passes when the old key is 401")
    rescanned = elf.rescan()
    row = elf.record_receipt("rescan", {}, rescanned, "0")
    check(row["decision"] == "pass" and row["outcome"] == "0", "rescan oracle passes at 0")

    key2 = "xai-" + os.urandom(18).hex()
    keyservice.register([key, key2])
    # register() replaces state; the first key is active again. Re-revoke is not required.
    keyservice.set_lying(True)
    root2 = tmp / "lie"
    root2.mkdir()
    (root2 / "app.py").write_text(f'TOKEN = "{key2}"\n')
    elf2 = sweep.Sweep(str(root2), fixer.Vault("test-env", dry_run=False))
    fid2 = next(iter(elf2.findings))
    elf2.fix_finding(fid2, "OTHER_TOKEN")
    lied = elf2.rotate_secret(fid2, "OTHER_TOKEN")
    check(lied.get("ok") is True, "lying provider still returns ok to the tool")
    check(_status(sweep.KEYSERVICE, key2) == 200, "lying provider leaves the old key live")
    row = elf2.record_receipt(
        "rotate_secret", {"finding_id": fid2, "env_var_name": "OTHER_TOKEN"}, lied, "old key dies",
    )
    check(row["decision"] == "misjudged" and row["expected"] == "401" and row["outcome"] == "200",
          "litmus catches expected 401, got 200")
    saved = litmus.read_rows()
    check(any(r["decision"] == "misjudged" for r in saved), "misjudged row is in the JSONL log")

    truth = {"moved": 1, "rotated": 1, "left": 2, "leaks": 0}
    report = "moved to 1Password: 1\nrotated (old key dead): 1\nleft in files: 0\nsecrets seen by Grok: 0\n"
    check(litmus.claims_conflict(report, truth), "misread when the report contradicts left count")
    truth["left"] = 0
    check(not litmus.claims_conflict(report, truth), "matching report is not a misread")
    check(sweep.load_tool_args("{") is None and sweep.load_tool_args('{"a": 1}') == {"a": 1},
          "bad tool JSON is rejected")

    # KEYSERVICE_LIE is honored by a fresh import, and POST /lie toggles at runtime.
    env = os.environ.copy()
    env["KEYSERVICE_LIE"] = "1"
    probe = subprocess.run(
        [sys.executable, "-c",
         "import sys; sys.path.insert(0, 'demo'); import keyservice; "
         "raise SystemExit(0 if keyservice.lying() else 1)"],
        cwd=ROOT, env=env, capture_output=True, text=True,
    )
    check(probe.returncode == 0, "KEYSERVICE_LIE=1 starts lying")
    import urllib.request
    req = urllib.request.Request(
        sweep.KEYSERVICE + "/lie", data=b'{"lie": false}', method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=3) as resp:
        body = json.load(resp)
    check(body["lie"] is False and keyservice.lying() is False, "POST /lie toggles the provider")
    srv.shutdown()

    # Atomic state write leaves a complete JSON file and no temp sibling.
    keyservice.save({"abc": "active"})
    check(json.loads(keyservice.STATE.read_text()) == {"abc": "active"}, "state file is complete JSON")
    leftovers = list(keyservice.STATE.parent.glob(".keyservice.*.tmp"))
    check(leftovers == [], "atomic save leaves no temp file")


if __name__ == "__main__":
    main()
