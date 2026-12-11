# Blind Sweep: house rules for coding agents

1. Never print, log, commit or send secret values to a model. The scanner keeps values inside
   `Finding.value`; anything model-facing must go through `Finding.public()` or `Sweep.redact()`.
2. Secrets reach 1Password only via `op environment secret create/edit ... -` with the value on stdin
   (never as a command-line argument, where it would show up in `ps`).
3. Never commit the generated `workshop/` folder or any `.env` file. Fixture secrets are generated
   at runtime by `demo/make_workshop.py` so this repo never contains secret-looking strings.
4. Run with `op run --environment $GROK_ENV -- .venv/bin/python sweep.py workshop --vault $VAULT_ENV`.
5. "secrets seen by Grok" in the sweep report must stay 0.
