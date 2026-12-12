"""Moves secret values into a 1Password Environment and rewrites code to read env vars.
The values pass from scanner -> here -> `op` over stdin. They are never returned."""

import json
import re
import subprocess
from pathlib import Path

NAME_RX = re.compile(r"^[A-Z_][A-Z0-9_]*$")


class Vault:
    def __init__(self, environment, dry_run=False):
        self.environment, self.dry_run = environment, dry_run
        self.stored = {}  # (fingerprint, name) -> env var name

    def put(self, name, value, fingerprint, force=False):
        key = (fingerprint, name)
        # A rotated key must be written even when this name was cached under an older fingerprint.
        if key in self.stored and not force:
            return f"already stored as {self.stored[key]}"
        if force:
            self.stored = {k: v for k, v in self.stored.items()
                           if not (isinstance(k, tuple) and len(k) > 1 and k[1] == name)}
        if not self.dry_run:
            self._write(name, value)
        self.stored[key] = name
        return f"stored in 1Password Environment as {name}" + (" (dry run)" if self.dry_run else "")

    def _write(self, name, value):
        """Update NAME if the Environment has it, otherwise create it.

        Never create blindly: `op environment secret create` accepts a name that already exists
        and adds a second copy, and from then on 1Password refuses to edit, read or delete either
        copy by name (secrets have no other identifier). So edit first, and create only when op
        says the name is not there."""
        payload = json.dumps({"value": value, "concealed": True})

        def op(verb):
            return subprocess.run(["op", "environment", "secret", verb, name, "-",
                                   "--environment", self.environment],
                                  input=payload, capture_output=True, text=True)

        r = op("edit")
        if r.returncode == 0:
            return
        err = r.stderr.lower()
        if "more than one" in err:
            raise RuntimeError(
                f"{name} exists more than once in 1Password Environment {self.environment}, and 1Password "
                f"can't update a duplicated name. Delete the extra copies of {name} in the 1Password app, then run again.")
        if "no secret with the provided name" in err:
            r = op("create")
            if r.returncode == 0:
                return
        raise RuntimeError(f"1Password refused to store {name}: {r.stderr.strip()[:200]}")


def rewrite(root, finding, name):
    """Replace the literal secret in the working tree with an env var reference."""
    if finding.kind == "Private key":
        raise RuntimeError("refusing to rewrite a private key; the base64 body would be left behind")
    path = Path(root) / finding.path
    text = path.read_text()
    v = finding.value
    suffix = path.suffix.lower()

    if path.name == ".env" or path.name.endswith(".env"):
        lines = [l for l in text.splitlines() if v not in l]
        path.write_text("\n".join(lines) + ("\n" if lines else ""))
        _gitignore(root, path.name)
        subprocess.run(["git", "rm", "-q", "--cached", "--ignore-unmatch", finding.path],
                       cwd=root, capture_output=True)
        return f"removed the line from {finding.path}, added it to .gitignore and untracked it"

    if suffix == ".py":
        ref = f'os.environ.get("{name}", "")'
        new = re.sub(r"""(["'])""" + re.escape(v) + r"\1", lambda m: ref, text)
        if not re.search(r"^import os\b", new, re.M):
            new = _after_docstring(new, "import os\n")
    elif suffix in {".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}:
        new = re.sub(r"""(["'`])""" + re.escape(v) + r"\1", f"process.env.{name}", text)
    else:  # json, yaml, toml, ini...: a ${VAR} placeholder the app or tool expands
        new = text.replace(v, "${" + name + "}")

    if new == text:
        raise RuntimeError(f"could not find the literal in {finding.path}")
    path.write_text(new)
    return f"replaced the literal in {finding.path}:{finding.line} with a reference to {name}"


def _gitignore(root, entry):
    gi = Path(root) / ".gitignore"
    lines = gi.read_text().splitlines() if gi.exists() else []
    if entry not in lines:
        gi.write_text("\n".join(lines + [entry]) + "\n")


def _after_docstring(text, insert):
    m = re.match(r'(\s*(?:"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\')\s*\n)', text)
    return text[:m.end()] + insert + text[m.end():] if m else insert + text
