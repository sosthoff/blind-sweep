"""Blind Sweep live dashboard.

    op run --environment $GROK_ENV -- .venv/bin/python ui/server.py --vault $VAULT_ENV
    open http://127.0.0.1:8800

Serves ui/index.html and a small JSON/SSE API that drives the real sweep, guards and
fake provider. Secret values never reach the browser: files are sent with secrets masked.
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "demo")]
import grokbot_notify  # noqa: E402
import guard_agent  # noqa: E402
import keyservice  # noqa: E402
import litmus  # noqa: E402
import scanner  # noqa: E402
import sweep  # noqa: E402

WORKSHOP = ROOT / "workshop"
PY = sys.executable
ANSI = re.compile(r"\x1b\[[0-9;]*m")
STATE = {"vault": None, "leaked": {}, "stats": {}, "lock": threading.Lock()}  # leaked: id -> (kind, value), memory only


def sh(cmd, cwd=None, env=None, clean=False):
    """clean=True: start from a bare environment, so secrets this server got from op run don't leak in."""
    base = {k: os.environ[k] for k in ("PATH", "HOME", "USER", "TMPDIR") if k in os.environ} if clean else os.environ
    r = subprocess.run(cmd, cwd=cwd, shell=isinstance(cmd, str), stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True, env={**base, **(env or {})})
    return ANSI.sub("", r.stdout).strip(), r.returncode


def mask(value):
    m = keyservice.PREFIX.match(value)
    return (m.group(1) if m else "") + "••••••••"


def files_view():
    """Workshop files with every secret replaced by ⟦masked⟧ markers, plus history leaks."""
    findings = scanner.scan(WORKSHOP) if WORKSHOP.exists() else []
    values = sorted({f.value for f in findings if not f.commit}, key=len, reverse=True)
    out = []
    for p in sorted(WORKSHOP.rglob("*")):
        rel = p.relative_to(WORKSHOP)
        if not p.is_file() or rel.parts[0] in {".git", ".claude"}:
            continue
        text = p.read_text(errors="replace")
        for v in values:
            text = text.replace(v, f"⟦{mask(v)}⟧")
        out.append({"path": str(rel), "content": text})
    history = []
    for f in findings:
        if not f.commit:
            continue
        status = key_status(f.value)
        history.append({"path": f.path, "commit": f.commit[:7], "kind": f.kind,
                        "status": status, "live": status == 200})
    tracked, _ = sh(["git", "ls-files"], cwd=WORKSHOP)
    return {"files": out, "history": history, "tracked": tracked.splitlines()}


def key_status(value):
    try:
        req = Request(f"http://127.0.0.1:{keyservice.PORT}/check", headers={"Authorization": f"Bearer {value}"})
        return urlopen(req, timeout=3).status
    except Exception as e:  # HTTPError carries the code
        return getattr(e, "code", 0)


def provider_status():
    return [{"id": fid, "kind": kind, "preview": mask(value), "status": key_status(value)}
            for fid, (kind, value) in STATE["leaked"].items()]


def workshop_snapshot():
    """Fresh files, live key statuses, and the presenter lie toggle. No secret values."""
    return {**files_view(), "provider": provider_status(), "lie": provider_lie().get("lie"),
            "stats": STATE["stats"]}


def needs_reset():
    """True when the demo workshop is missing, already swept clean, or has revoked keys."""
    if not WORKSHOP.exists():
        return True
    findings = scanner.scan(WORKSHOP)
    live_files = [f for f in findings if not f.commit]
    if not live_files:
        return True
    return any(key_status(f.value) == 401 for f in live_files)


def reset(clear_lie=True):
    """Rebuild the leaky workshop and its provider keys before the HTTP response returns."""
    out, code = sh([PY, str(ROOT / "demo" / "make_workshop.py"), str(WORKSHOP)])
    if code != 0:
        raise RuntimeError(out[:200] or "workshop rebuild failed")
    findings = scanner.scan(WORKSHOP)
    # Register in this process so the in-process key service sees the new keys as live.
    keyservice.register([f.value for f in findings if f.value])
    if clear_lie:
        set_provider_lie({"lie": False})
    STATE["leaked"] = {f.id: (f.kind, f.value) for f in findings}
    STATE["stats"] = {}
    log = litmus.log_path()
    if log.exists():
        log.unlink()
    return {"log": out, **workshop_snapshot()}


def run_app():
    plain, _ = sh(["python3", "app.py"], cwd=WORKSHOP, clean=True)
    vaulted, _ = sh(["op", "run", "--environment", STATE["vault"], "--", "python3", "app.py"], cwd=WORKSHOP, clean=True)
    remaining = len([f for f in scanner.scan(WORKSHOP) if not f.commit]) if WORKSHOP.exists() else 0
    return {"without": plain, "with": vaulted, "vault": STATE["vault"],
            "remaining": remaining, "provider": provider_status()}


def commit_guard():
    sh([str(ROOT / "install_hooks.sh"), str(WORKSHOP)])
    sh(["git", "config", "blindsweep.vault", STATE["vault"]], cwd=WORKSHOP)
    sh("git add -A && git commit -qm 'Sweep fixes'", cwd=WORKSHOP)
    key = "sk_test_" + os.urandom(18).hex()[:24]
    (WORKSHOP / "billing.py").write_text(f'import stripe\n\nstripe.api_key = "{key}"\n')
    attempt = 'import stripe\n\nstripe.api_key = "sk_test_••••••••"\n'
    sh(["git", "add", "billing.py"], cwd=WORKSHOP)
    log, code = sh(["git", "commit", "-m", "Add billing"], cwd=WORKSHOP)
    committed, _ = sh(["git", "show", "HEAD:billing.py"], cwd=WORKSHOP)
    return {"attempt": attempt, "log": log.replace(key, mask(key)), "committed": committed, "ok": code == 0}


def agent_guard():
    os.environ["BLIND_SWEEP_VAULT"] = STATE["vault"]
    key = "xai-" + os.urandom(30).hex()[:40]
    attempts = [
        ("Read", ".env", {"tool_name": "Read", "tool_input": {"file_path": str(WORKSHOP / ".env")}}),
        ("Bash", "op run --environment … -- printenv",
         {"tool_name": "Bash", "tool_input": {"command": "op run --environment x -- printenv"}}),
        ("Write", 'grok.py: GROK_KEY = "xai-••••••••"',
         {"tool_name": "Write", "tool_input": {"file_path": "grok.py", "content": f'GROK_KEY = "{key}"\n'}}),
        ("Bash", "op run --environment … -- python app.py",
         {"tool_name": "Bash", "tool_input": {"command": "op run --environment x -- python app.py"}}),
    ]
    rows = []
    for tool, label, event in attempts:
        event["cwd"] = str(WORKSHOP)
        d = guard_agent.decide(event)
        guard_agent.log(event, d)
        reason = d["hookSpecificOutput"]["permissionDecisionReason"] if d else "Allowed: op run is the safe way to use secrets."
        rows.append({"tool": tool, "label": label, "denied": bool(d), "reason": reason.replace(key, mask(key))})
    return {"attempts": rows}


def vault_names():
    out, code = sh(["op", "environment", "secret", "list", STATE["vault"], "--format=json"])
    try:
        return {"names": list(dict.fromkeys(s["name"] for s in json.loads(out)))}
    except json.JSONDecodeError:
        return {"names": [], "error": out[:200]}


def repos(limit):
    out, _ = sh([PY, str(ROOT / "sweep_repos.py"), "--limit", str(limit)])
    return {"log": out}


def provider_lie():
    try:
        with urlopen(f"http://127.0.0.1:{keyservice.PORT}/status", timeout=3) as r:
            return {"lie": bool(json.load(r).get("lie"))}
    except Exception:
        return {"lie": keyservice.lying()}


def set_provider_lie(body):
    if not isinstance(body, dict):
        body = {}
    payload = {"lie": bool(body["lie"])} if "lie" in body else {}
    req = Request(
        f"http://127.0.0.1:{keyservice.PORT}/lie",
        data=json.dumps(payload).encode(),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urlopen(req, timeout=3) as r:
            return json.load(r)
    except Exception as e:
        return {"lie": keyservice.lying(), "error": type(e).__name__}


class Handler(BaseHTTPRequestHandler):
    def _json(self, body, code=200):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in {"/", "/index.html"}:
            data = (ROOT / "ui" / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            return self.wfile.write(data)
        routes = {"/api/files": files_view, "/api/provider": provider_status, "/api/vault": vault_names,
                  "/api/workshop": workshop_snapshot,
                  "/api/litmus": lambda: {"rows": litmus.read_rows()},
                  "/api/config": lambda: {"vault": bool(STATE["vault"]), "vault_name": STATE["vault"],
                                          "grok": bool(os.environ.get("XAI_API_KEY")),
                                          "grokbot_webhook": grokbot_notify.is_configured(),
                                          "model": sweep.MODEL, "stats": STATE["stats"], **provider_lie()}}
        if path in routes:
            return self._json(routes[path]())
        if path == "/api/sweep":
            return self.stream_sweep()
        self._json({"error": "not found"}, 404)

    def do_POST(self):
        path = self.path.split("?")[0]
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n) if n else b""
        if path == "/api/lie":
            try:
                body = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                body = {}
            return self._json(set_provider_lie(body))
        routes = {"/api/reset": reset, "/api/app": run_app, "/api/guard/commit": commit_guard,
                  "/api/guard/agent": agent_guard, "/api/repos": lambda: repos(10)}
        if path not in routes:
            return self._json({"error": "not found"}, 404)
        if path == "/api/reset" and STATE.get("cancel"):
            STATE["cancel"].set()
        with STATE["lock"]:
            try:
                self._json(routes[path]())
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as e:
                try:
                    self._json({"error": f"{type(e).__name__}: {e}"}, 500)
                except (BrokenPipeError, ConnectionResetError):
                    pass

    def stream_sweep(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        try:
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            return

        cancel = threading.Event()
        if STATE.get("cancel"):
            STATE["cancel"].set()

        def send(kind, data):
            if kind == "done":
                STATE["stats"] = data
            try:
                self.wfile.write(f"event: {kind}\ndata: {json.dumps(data)}\n\n".encode())
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                cancel.set()

        with STATE["lock"]:
            if cancel.is_set():
                return
            STATE["cancel"] = cancel
            if needs_reset():
                snap = reset(clear_lie=False)
                send("auto_reset", snap)
            sweep.LISTENERS.append(send)
            try:
                sweep.run_sweep(str(WORKSHOP), STATE["vault"], cancel=cancel)
            except BaseException as e:  # run_sweep may sys.exit on missing key
                send("error", {"message": str(e) or type(e).__name__})
            finally:
                sweep.LISTENERS.remove(send)
                if STATE.get("cancel") is cancel:
                    STATE["cancel"] = None
        if not cancel.is_set():
            send("files", files_view())
            send("provider", {"rows": provider_status()})
            send("end", {})

    def log_message(self, *args):
        pass


def start_keyservice():
    with socket.socket() as s:
        if s.connect_ex(("127.0.0.1", keyservice.PORT)) == 0:
            return  # already running
    srv = ThreadingHTTPServer(("127.0.0.1", keyservice.PORT), keyservice.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vault", default=os.environ.get("VAULT_ENV"), help="1Password Environment for swept secrets")
    ap.add_argument("--port", type=int, default=8800)
    a = ap.parse_args()
    if not a.vault:
        sys.exit("Pass --vault <1Password Environment ID> (or set VAULT_ENV).")
    if not os.environ.get("XAI_API_KEY"):
        sys.exit("Missing XAI_API_KEY. Start with: op run --environment $GROK_ENV -- .venv/bin/python ui/server.py")
    STATE["vault"] = a.vault
    start_keyservice()
    if not WORKSHOP.exists():
        reset()
    else:
        STATE["leaked"] = {f.id: (f.kind, f.value) for f in scanner.scan(WORKSHOP)}
    print(f"🧝 Blind Sweep dashboard on http://127.0.0.1:{a.port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
