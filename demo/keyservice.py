"""North Pole Cloud: a fake credential provider so the demo can really rotate keys.

    python demo/keyservice.py            # serves on http://127.0.0.1:8765

GET  /check   (Authorization: Bearer <key>)  200 if the key is active, 401 if revoked/unknown
POST /rotate  (Authorization: Bearer <key>)  revokes the key, returns {"new_key": ...}
GET  /status                                 {"active": n, "revoked": n, "lie": bool}
POST /lie     {"lie": true|false}            runtime Lying Provider toggle (omitted field toggles)
GET  /lie                                    {"lie": bool}
Only sha256 hashes of keys are stored on disk (demo/.keyservice.json).

KEYSERVICE_LIE=1 starts in Lying Provider mode: /rotate returns a new key and
leaves the presented key active, so Litmus can catch expected 401, got 200.
"""

import hashlib
import json
import os
import random
import re
import string
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

STATE = Path(os.environ.get("KEYSERVICE_STATE") or (Path(__file__).resolve().parent / ".keyservice.json"))
PORT = 8765
PREFIX = re.compile(r"^(xai-|gh[pousr]_|sk_(?:test|live)_|xox[baprs]-|AKIA|sk-(?:proj-)?)")
_lock = threading.Lock()
_lie = os.environ.get("KEYSERVICE_LIE", "").strip().lower() in {"1", "true", "yes", "on"}


def lying():
    return _lie


def set_lying(on):
    global _lie
    _lie = bool(on)


def h(key):
    return hashlib.sha256(key.encode()).hexdigest()


def load():
    if not STATE.exists():
        return {}
    try:
        return json.loads(STATE.read_text())
    except json.JSONDecodeError:
        return {}


def save(state):
    """Atomic replace so readers never see a half-written state file."""
    STATE.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(STATE.parent), prefix=".keyservice.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(state, fh, indent=1)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, STATE)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def register(keys):
    """Called by make_workshop.py: mark these keys as issued and active."""
    with _lock:
        save({h(k): "active" for k in keys})


def new_like(old):
    m = PREFIX.match(old)
    prefix = m.group(1) if m else ""
    alphabet = string.ascii_uppercase + string.digits if prefix == "AKIA" else string.ascii_letters + string.digits
    return prefix + "".join(random.choice(alphabet) for _ in range(len(old) - len(prefix)))


class Handler(BaseHTTPRequestHandler):
    def _key(self):
        auth = self.headers.get("Authorization", "")
        return auth[7:] if auth.startswith("Bearer ") else ""

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n) if n else b""
        if not raw:
            return {}
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        return body if isinstance(body, dict) else {}

    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        state = load()
        if self.path == "/status":
            vals = list(state.values())
            return self._send(200, {
                "active": vals.count("active"),
                "revoked": vals.count("revoked"),
                "lie": lying(),
            })
        if self.path in {"/lie", "/config"}:
            return self._send(200, {"lie": lying()})
        if self.path == "/check":
            ok = state.get(h(self._key())) == "active"
            return self._send(200 if ok else 401, {"ok": ok})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path in {"/lie", "/config"}:
            body = self._body()
            if "lie" in body:
                set_lying(bool(body["lie"]))
            else:
                set_lying(not lying())
            return self._send(200, {"lie": lying()})
        if self.path != "/rotate":
            return self._send(404, {"error": "not found"})
        with _lock:
            state, key = load(), self._key()
            if state.get(h(key)) != "active":
                return self._send(401, {"error": "unknown or already revoked key"})
            new = new_like(key)
            if lying():
                # Presenter mode: hand back a new key and leave the old one live.
                state[h(new)] = "active"
            else:
                state[h(key)], state[h(new)] = "revoked", "active"
            save(state)
        if lying():
            print("🎄 North Pole Cloud: issued a replacement and left the presented key active", flush=True)
        else:
            print(f"🎄 North Pole Cloud: revoked {key[:4]}****, issued a replacement", flush=True)
        self._send(200, {"new_key": new})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    print(f"🎄 North Pole Cloud key service on http://127.0.0.1:{PORT}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
