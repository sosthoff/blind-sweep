"""North Pole Cloud: a fake credential provider so the demo can really rotate keys.

    python demo/keyservice.py            # serves on http://127.0.0.1:8765

GET  /check   (Authorization: Bearer <key>)  200 if the key is active, 401 if revoked/unknown
POST /rotate  (Authorization: Bearer <key>)  revokes the key, returns {"new_key": ...}
GET  /status                                 {"active": n, "revoked": n}
Only sha256 hashes of keys are stored on disk (demo/.keyservice.json).
"""

import hashlib
import json
import random
import re
import string
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

STATE = Path(__file__).resolve().parent / ".keyservice.json"
PORT = 8765
PREFIX = re.compile(r"^(xai-|gh[pousr]_|sk_(?:test|live)_|xox[baprs]-|AKIA|sk-(?:proj-)?)")


def h(key):
    return hashlib.sha256(key.encode()).hexdigest()


def load():
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save(state):
    STATE.write_text(json.dumps(state, indent=1))


def register(keys):
    """Called by make_workshop.py: mark these keys as issued and active."""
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
            return self._send(200, {"active": vals.count("active"), "revoked": vals.count("revoked")})
        if self.path == "/check":
            ok = state.get(h(self._key())) == "active"
            return self._send(200 if ok else 401, {"ok": ok})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/rotate":
            return self._send(404, {"error": "not found"})
        state, key = load(), self._key()
        if state.get(h(key)) != "active":
            return self._send(401, {"error": "unknown or already revoked key"})
        new = new_like(key)
        state[h(key)], state[h(new)] = "revoked", "active"
        save(state)
        print(f"🎄 North Pole Cloud: revoked {key[:4]}****, issued a replacement", flush=True)
        self._send(200, {"new_key": new})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    print(f"🎄 North Pole Cloud key service on http://127.0.0.1:{PORT}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
