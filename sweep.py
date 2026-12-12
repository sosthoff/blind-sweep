"""Blind Sweep: Santa's Security Elf.

Finds leaked credentials in a repo, moves them into a 1Password Environment and
rewrites the code to read env vars, while Grok only ever sees redacted findings.

    op run --environment <grok-env-id> -- python sweep.py <repo> --vault <environment>
"""

import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.request
import uuid

import httpx
from openai import OpenAI

import fixer
import grokbot_notify
import litmus
import scanner

MODEL = os.environ.get("SWEEP_MODEL", "grok-4.7")
MAX_TURNS = 30
KEYSERVICE = os.environ.get("KEYSERVICE_URL", "http://127.0.0.1:8765")

SYSTEM = """You are Santa's Security Elf. You clean leaked credentials out of a code repository.
You never see secret values: only redacted findings. Values are moved by your tools, not by you.

Work like this:
1. Call list_findings. Use show_context when you need to understand how a secret is used.
2. For each finding in the working tree, call fix_finding with a good UPPER_SNAKE_CASE env var name.
   Reuse the name the code already uses when there is one (e.g. XAI_API_KEY). For a generic key such
   as "password" inside a database block, choose a descriptive name like DB_PASSWORD.
3. Every leaked key should be considered compromised. Call rotate_secret for each finding:
   for working-tree findings use the same env var name you used in fix_finding; for findings marked
   only_in_git_history (which editing files cannot remove) use the name the code used.
   If rotation fails (provider unsupported or unreachable), call flag_for_rotation instead.
4. Call rescan to confirm the working tree is clean.
5. Finish with a short report: what you fixed, what you rotated, anything that still needs a human,
   and one sentence on risk. Include the counts (moved, rotated, left in files, secrets seen by Grok).
Never ask for or guess secret values.
Never call fix_finding on a Private key. The scanner only sees the header line; rewriting it would
leave the base64 body in the file. Call flag_for_rotation for those.
Every tool call must include "expected": one short line describing the outcome you expect.
Litmus checks the world afterwards with its own oracle. A tool result of ok is not proof.
When you rotate a secret you already vaulted, pass that same env var name."""


def _schema(properties, required):
    properties = dict(properties)
    properties["expected"] = {
        "type": "string",
        "description": "One line: the outcome you expect from this call.",
    }
    return {"type": "object", "properties": properties, "required": list(required) + ["expected"]}


TOOLS = [
    {"type": "function", "function": {
        "name": "list_findings", "description": "List leaked credentials found in the repo (redacted).",
        "parameters": _schema({}, [])}},
    {"type": "function", "function": {
        "name": "show_context", "description": "Show the code around a finding, with secrets redacted.",
        "parameters": _schema({"finding_id": {"type": "string"}}, ["finding_id"])}},
    {"type": "function", "function": {
        "name": "fix_finding",
        "description": "Move the secret into the 1Password Environment under env_var_name and rewrite "
                       "the file to read it from the environment. Do not use this on Private key findings.",
        "parameters": _schema({
            "finding_id": {"type": "string"},
            "env_var_name": {"type": "string", "description": "UPPER_SNAKE_CASE"},
        }, ["finding_id", "env_var_name"])}},
    {"type": "function", "function": {
        "name": "flag_for_rotation",
        "description": "Record that a secret must be rotated at its provider (e.g. it is in git history, "
                       "or it is a private key whose body must not be rewritten).",
        "parameters": _schema({
            "finding_id": {"type": "string"}, "reason": {"type": "string"},
        }, ["finding_id", "reason"])}},
    {"type": "function", "function": {
        "name": "rotate_secret",
        "description": "Revoke the leaked key at its provider and store the replacement in the 1Password "
                       "Environment under env_var_name. You never see either key.",
        "parameters": _schema({
            "finding_id": {"type": "string"},
            "env_var_name": {"type": "string", "description": "UPPER_SNAKE_CASE"},
        }, ["finding_id", "env_var_name"])}},
    {"type": "function", "function": {
        "name": "rescan", "description": "Scan the working tree again and report what is left.",
        "parameters": _schema({}, [])}},
]

C = {"dim": "\033[2m", "red": "\033[31m", "green": "\033[32m", "yellow": "\033[33m",
     "bold": "\033[1m", "off": "\033[0m"} if sys.stdout.isatty() else dict.fromkeys(
    ["dim", "red", "green", "yellow", "bold", "off"], "")


LISTENERS = []  # callables(kind, data) for the live dashboard


def emit(_event, **data):
    for listener in LISTENERS:
        listener(_event, data)


def say(color, text):
    print(f"{C[color]}{text}{C['off']}")


def load_tool_args(raw):
    try:
        data = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _on_wire(value, haystack):
    raw = value.encode("utf-8", "replace")
    if not raw:
        return False
    encoded = base64.b64encode(raw)
    variants = (raw, encoded, encoded.rstrip(b"="), raw.hex().encode(), raw.hex().upper().encode())
    return any(piece and piece in haystack for piece in variants)


def grok_client(sweep):
    """OpenAI client whose outbound bytes are checked for known secret values."""
    http = httpx.Client(event_hooks={"request": [sweep.note_wire]})
    return OpenAI(
        api_key=os.environ["XAI_API_KEY"],
        base_url="https://api.x.ai/v1",
        timeout=30,
        max_retries=2,
        http_client=http,
    )


class Sweep:
    def __init__(self, root, vault):
        self.root, self.vault = root, vault
        self.findings = {f.id: f for f in scanner.scan(root)}
        self.all_values = {f.value for f in self.findings.values()}
        self.fixed, self.rotate, self.rotated, self.outbound = [], [], [], []
        self.wire_seen = set()
        self.run_id = uuid.uuid4().hex
        self.step_n = 0
        self.receipts = []

    def redact(self, text):
        for f in self.findings.values():
            text = text.replace(f.value, f"[REDACTED {f.id}]")
        for v in self.all_values:  # includes replacement keys from rotation
            text = text.replace(v, "[REDACTED]")
        return text

    def leaks(self):
        """How many known secret values were actually on the wire to Grok."""
        return len(self.wire_seen)

    def note_wire(self, request):
        """httpx request hook: scan the outbound HTTP bytes (raw, base64, hex)."""
        try:
            self._note_wire(request)
        except Exception:
            return

    def _note_wire(self, request):
        chunks = []
        try:
            content = request.content
            if content:
                chunks.append(content if isinstance(content, (bytes, bytearray)) else str(content).encode())
        except Exception:
            pass
        try:
            chunks.append(str(request.url).encode())
        except Exception:
            pass
        try:
            chunks.append("\n".join(f"{k}: {v}" for k, v in request.headers.items()).encode())
        except Exception:
            pass
        haystack = b"\n".join(chunks)
        for value in list(self.all_values):
            if value and _on_wire(value, haystack):
                self.wire_seen.add(value)

    def _fixed_name(self, finding):
        for done, name in self.fixed:
            if done is finding or done.id == finding.id:
                return name
        return None

    # ---- tools -------------------------------------------------------------
    def list_findings(self):
        return [f.public() for f in self.findings.values()]

    def show_context(self, finding_id):
        f = self.findings[finding_id]
        if f.commit:
            return {"note": f"{f.path} no longer contains it; it was added in commit {f.commit[:7]}."}
        with open(os.path.join(self.root, f.path)) as fh:
            lines = fh.read().splitlines()
        lo, hi = max(0, f.line - 4), min(len(lines), f.line + 3)
        return {"file": f.path, "lines": self.redact("\n".join(
            f"{i + 1:>4} {lines[i]}" for i in range(lo, hi)))}

    def fix_finding(self, finding_id, env_var_name):
        f = self.findings[finding_id]
        if f.commit:
            return {"error": "This one only lives in git history. Use flag_for_rotation."}
        if f.kind == "Private key":
            reason = "private key: refusing to rewrite so the base64 body is not left behind"
            if not any(done is f for done, _reason in self.rotate):
                self.rotate.append((f, reason))
                emit("flagged", id=f.id, kind=f.kind, reason=reason)
            return {"error": "Private keys are not auto-fixed. Flagged for rotation so the key body is not left behind."}
        if not fixer.NAME_RX.match(env_var_name):
            return {"error": "env_var_name must be UPPER_SNAKE_CASE"}
        if any(done is f for done, _ in self.fixed):
            return {"ok": True, "note": "already fixed earlier",
                    "env_var": self._fixed_name(f) or env_var_name}
        say("yellow", f"  🔐 {f.id} {f.kind} in {f.path} → 1Password as {env_var_name}")
        stored = self.vault.put(env_var_name, f.value, f.fingerprint)
        edited = fixer.rewrite(self.root, f, env_var_name)
        self.fixed.append((f, env_var_name))
        emit("fixed", id=f.id, kind=f.kind, file=f.path, name=env_var_name)
        return {"ok": True, "vault": stored, "code": edited, "env_var": env_var_name}

    def flag_for_rotation(self, finding_id, reason):
        f = self.findings[finding_id]
        if any(done is f for done, _reason in self.rotate):
            return {"ok": True, "note": "already flagged"}
        say("red", f"  ♻️  {f.id} {f.kind} must be rotated: {reason}")
        self.rotate.append((f, reason))
        emit("flagged", id=f.id, kind=f.kind, reason=reason)
        return {"ok": True}

    def rotate_secret(self, finding_id, env_var_name):
        f = self.findings[finding_id]
        # The name already vaulted wins over a mismatched model argument.
        name = self._fixed_name(f) or env_var_name
        if not fixer.NAME_RX.match(name or ""):
            return {"error": "env_var_name must be UPPER_SNAKE_CASE"}
        req = urllib.request.Request(f"{KEYSERVICE}/rotate", method="POST", data=b"",
                                     headers={"Authorization": f"Bearer {f.value}"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                body = json.load(r)
            new = body["new_key"]
        except urllib.error.HTTPError as e:
            return {"error": f"provider refused rotation (HTTP {e.code})"}
        except json.JSONDecodeError:
            return {"error": "provider returned unreadable JSON"}
        except (KeyError, TypeError):
            return {"error": "provider returned no new key"}
        except (urllib.error.URLError, OSError):
            return {"error": "provider unreachable"}
        self.all_values.add(new)
        # Always edit/create this exact name. Never treat the new key as "already stored".
        self.vault.put(name, new, scanner.fingerprint_of(new), force=True)
        say("green", f"  ♻️  {f.id} {f.kind}: provider accepted rotation · new key → 1Password as {name}")
        self.rotated.append((f, name))
        emit("rotated", id=f.id, kind=f.kind, name=name)
        return {"ok": True, "old_key": "revoked at provider",
                "new_key": f"stored in 1Password as {name}", "env_var": name}

    def _oracle(self, action, call_args, result, finding):
        env = self.vault.environment
        if action == "fix_finding":
            name = ""
            if isinstance(result, dict) and result.get("env_var"):
                name = result["env_var"]
            elif call_args:
                name = call_args.get("env_var_name") or ""
            if finding is None:
                return False, "in vault + file clean", "unknown finding", {}
            return litmus.oracle_fix(self.root, env, finding, name)
        if action == "rotate_secret":
            if isinstance(result, dict) and result.get("env_var"):
                name = result["env_var"]
            elif finding is not None:
                name = self._fixed_name(finding) or (call_args or {}).get("env_var_name") or ""
            else:
                name = (call_args or {}).get("env_var_name") or ""
            old = finding.value if finding is not None else ""
            return litmus.oracle_rotate(env, old, name, KEYSERVICE)
        if action == "rescan":
            return litmus.oracle_rescan(self.root)
        return None

    def record_receipt(self, action, call_args, result, model_expected):
        self.step_n += 1
        finding = None
        if isinstance(call_args, dict) and call_args.get("finding_id"):
            finding = self.findings.get(call_args["finding_id"])
        oracle = self._oracle(action, call_args, result, finding)
        row = litmus.record_tool(
            run_id=self.run_id,
            step=self.step_n,
            action=action,
            model_expected=self.redact(model_expected or ""),
            result=result,
            oracle=oracle,
            finding_id=finding.id if finding is not None else "",
            file=finding.path if finding is not None else "",
        )
        self.receipts.append(row)
        return row

    def rescan(self):
        left = [f for f in scanner.scan(self.root) if not f.commit]
        say("dim", f"  🔎 rescan: {len(left)} secret(s) left in the working tree")
        emit("rescan", remaining=len(left))
        return {"remaining_in_working_tree": [f.public() for f in left]}


def run_sweep(repo, vault_env, dry_run=False, cancel=None):
    """Run the elf on a repo. Returns (sweep, final_report_text)."""
    if not os.environ.get("XAI_API_KEY"):
        sys.exit("Missing XAI_API_KEY. Run with: op run --environment <id> -- python sweep.py ...")

    sweep = Sweep(repo, fixer.Vault(vault_env, dry_run))
    say("bold", f"🧝 Security Elf sweeping {repo}: {len(sweep.findings)} leaked secret(s) found")
    report = ""
    emit("start", findings=[f.public() for f in sweep.findings.values()])
    if not sweep.findings:
        return sweep, "No leaked secrets found."

    client = grok_client(sweep)
    repo_name = os.path.basename(os.path.abspath(repo))
    messages = [{"role": "system", "content": SYSTEM},
                {"role": "user", "content": f"Sweep the repo '{repo_name}'."}]
    sweep.outbound += [m["content"] for m in messages]

    for _ in range(MAX_TURNS):
        if cancel and cancel.is_set():
            return sweep, ""
        emit("thinking")
        msg = client.chat.completions.create(model=MODEL, messages=messages, tools=TOOLS).choices[0].message
        if cancel and cancel.is_set():
            return sweep, ""
        if not msg.tool_calls:
            report = sweep.redact(msg.content or "")
            print("\n" + report)
            emit("report_text", text=report)
            break
        messages.append(msg.model_dump(exclude_none=True))
        if msg.content:
            emit("grok_says", text=sweep.redact(msg.content))
        for call in msg.tool_calls:
            if cancel and cancel.is_set():
                return sweep, ""
            args_ = load_tool_args(call.function.arguments)
            if args_ is None:
                emit("tool_call", name=call.function.name, args={})
                result = {"error": "could not parse tool arguments"}
                expected, call_args = "", {}
            else:
                emit("tool_call", name=call.function.name, args=dict(args_))
                expected = args_.pop("expected", "")
                if not isinstance(expected, str):
                    expected = "" if expected is None else str(expected)
                call_args = args_
                try:
                    result = getattr(sweep, call.function.name)(**call_args)
                except Exception as e:
                    result = {"error": sweep.redact(f"{type(e).__name__}: {e}")}
            content = sweep.redact(json.dumps(result))
            sweep.outbound.append(content)
            messages.append({"role": "tool", "tool_call_id": call.id, "content": content})
            try:
                parsed = json.loads(content)
            except json.JSONDecodeError:
                parsed = {"error": "unreadable tool result"}
            receipt = sweep.record_receipt(call.function.name, call_args, result, expected)
            emit("tool_result", name=call.function.name, result=parsed, leaks=sweep.leaks())
            emit("litmus", **receipt)
            if receipt.get("decision") == "misjudged":
                finding = sweep.findings.get((call_args or {}).get("finding_id", ""))
                env_var = result.get("env_var") if isinstance(result, dict) else ""
                if not env_var and finding is not None:
                    env_var = sweep._fixed_name(finding) or ""
                notified = grokbot_notify.notify_async({
                    "event": "litmus_misjudged",
                    "repo": repo_name,
                    "file": finding.path if finding else "",
                    "kind": finding.kind if finding else "",
                    "env_var": env_var or "",
                    "fingerprint": finding.fingerprint if finding else "",
                    "outcome": receipt.get("outcome") or "",
                    "litmus_verdict": "misjudged",
                    "wire_secrets_seen": sweep.leaks(),
                })
                emit("grokbot_notified", **notified)
    else:
        say("red", "The elf ran out of steps.")

    left = [f for f in scanner.scan(repo) if not f.commit]
    truth = {
        "moved": len(sweep.fixed),
        "rotated": len(sweep.rotated),
        "flagged": len(sweep.rotate),
        "left": len(left),
        "leaks": sweep.leaks(),
    }
    conflict = litmus.claims_conflict(report, truth)
    sweep.step_n += 1
    claims_row = litmus.record_claims(
        run_id=sweep.run_id, step=sweep.step_n, report=report, truth=truth, conflict=conflict,
    )
    sweep.receipts.append(claims_row)
    misjudged = any(row.get("decision") == "misjudged" for row in sweep.receipts)
    if misjudged:
        overall = "misjudged"
    elif conflict:
        overall = "misread"
    else:
        overall = "pass"
    emit("litmus", **claims_row)
    emit("claims_vs_receipts", diagnosis=overall, misread=conflict, misjudged=misjudged,
         wire_secrets_seen=truth["leaks"], ground_truth=truth, claims=report,
         receipts=[{k: row.get(k) for k in (
             "step", "action", "decision", "expected", "outcome", "evidence_text", "meta",
         )} for row in sweep.receipts])
    say("bold", "\n── Sweep report ──")
    say("green", f"  moved to 1Password: {len(sweep.fixed)}")
    say("green", f"  rotated (old key dead): {len(sweep.rotated)}")
    say("red" if sweep.rotate else "green", f"  must rotate:        {len(sweep.rotate)}")
    say("red" if left else "green", f"  left in files:      {len(left)}")
    say("green" if sweep.leaks() == 0 else "red",
        f"  secrets seen by Grok: {sweep.leaks()} (verified on the wire)")
    say("green" if overall == "pass" else "red", f"  litmus:             {overall}")
    emit("done", moved=len(sweep.fixed), rotated=len(sweep.rotated), flagged=len(sweep.rotate),
         left=len(left), leaks=sweep.leaks(), litmus=overall)
    notified = grokbot_notify.notify_async({
        "event": "sweep_complete",
        "repo": repo_name,
        "outcome": "clean" if not left and overall == "pass" else overall,
        "litmus_verdict": overall,
        "wire_secrets_seen": truth["leaks"],
    })
    emit("grokbot_notified", **notified)
    return sweep, report


def main():
    ap = argparse.ArgumentParser(description="Santa's Security Elf")
    ap.add_argument("repo")
    ap.add_argument("--vault", required=True, help="1Password Environment ID or name to store secrets in")
    ap.add_argument("--dry-run", action="store_true", help="don't write to 1Password")
    args = ap.parse_args()
    run_sweep(args.repo, args.vault, args.dry_run)


if __name__ == "__main__":
    main()
