"""Offline checks for the dashboard server, workshop fixture, redaction, and UI guardrails.
No network, no 1Password account, never touches the live workshop/ or ports 8765/8800.

    python3 tests/verify_ui.py
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "demo"))
sys.path.insert(0, str(ROOT / "ui"))


def check(cond, label):
    if not cond:
        raise SystemExit("FAIL " + label)
    print("ok", label)


def main():
    tmp = Path(tempfile.mkdtemp(prefix="blind-sweep-ui-verify-"))
    os.environ["LITMUS_LOG"] = str(tmp / "steps.jsonl")
    os.environ["KEYSERVICE_STATE"] = str(tmp / "keys.json")

    server_and_fixture_checks(tmp)
    html_and_svg_checks()
    frontend_logic_checks()
    print("all ui checks passed")


def server_and_fixture_checks(tmp):
    import keyservice
    import scanner
    import server

    keyservice.STATE = tmp / "keys.json"
    keyservice.set_lying(False)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), keyservice.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    orig_port = keyservice.PORT
    orig_workshop = server.WORKSHOP
    try:
        keyservice.PORT = srv.server_address[1]
        server.WORKSHOP = tmp / "workshop"

        # 1. Reset Demo must untick Lying Provider both on North Pole Cloud and in the snapshot
        server.set_provider_lie({"lie": True})
        check(server.provider_lie().get("lie") is True, "Lying Provider toggles on")
        snap = server.reset()
        check(snap.get("lie") is False, "Reset Demo clears Lying Provider in snapshot")
        check(server.provider_lie().get("lie") is False, "Reset Demo clears Lying Provider on keyservice")

        # 2. Fixture has 6 live working-tree secrets (0 history-only) and all return HTTP 200
        findings = scanner.scan(server.WORKSHOP)
        in_tree = [f for f in findings if not f.commit]
        in_hist = [f for f in findings if f.commit]
        check(len(in_tree) == 6, "workshop fixture has 6 working-tree secrets")
        check(len(in_hist) == 0, "workshop fixture has 0 history-only secrets")
        prov = snap.get("provider", [])
        check(len(prov) == 6 and all(p.get("status") == 200 for p in prov),
              "all 6 workshop secrets start live (HTTP 200) at North Pole Cloud")

        # 3. API views must never leak raw secret values
        payloads = [
            ("workshop_snapshot", json.dumps(snap)),
            ("files_view", json.dumps(server.files_view())),
            ("provider_status", json.dumps(server.provider_status())),
        ]
        for label, blob in payloads:
            for f in findings:
                check(f.value not in blob, f"{label} never leaks raw {f.id}")

        # 4. Pre-sweep auto-reset (clear_lie=False) preserves an intentional Lying Provider tick
        server.set_provider_lie({"lie": True})
        snap2 = server.reset(clear_lie=False)
        check(snap2.get("lie") is True, "auto-reset before sweep preserves Lying Provider toggle")
        check(server.provider_lie().get("lie") is True, "keyservice stays lying across auto-reset")
        server.set_provider_lie({"lie": False})
    finally:
        keyservice.PORT = orig_port
        server.WORKSHOP = orig_workshop
        srv.shutdown()


def html_and_svg_checks():
    html = (ROOT / "ui" / "index.html").read_text()
    svgs_open = len(re.findall(r"<svg\b", html))
    svgs_close = len(re.findall(r"</svg>", html))
    check(svgs_open == svgs_close and svgs_open > 0, f"SVG tags balanced ({svgs_open}/{svgs_close})")

    scripts = re.findall(r"<script\b[^>]*>([\s\S]*?)</script>", html)
    check(len(scripts) == 1, "index.html has 1 inline script block")
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as f:
        f.write(scripts[0])
        js_path = f.name
    try:
        r = subprocess.run(["node", "--check", js_path], capture_output=True, text=True)
        check(r.returncode == 0, "inline JS passes node --check")
    finally:
        Path(js_path).unlink(missing_ok=True)

    for needle, label in [
        ('id="emergBadge"', "emergency badge element present"),
        ('id="santaSleigh"', "Santa sleigh SVG group present"),
        ('id="finaleOverlay"', "CHRISTMAS SAVED overlay present"),
        ("Santa's Security Elf", "Christmas-themed finale eyebrow present"),
        ("CHRISTMAS SAVED", "CHRISTMAS SAVED headline present"),
        ("Grok Bot alert sent", "honest Grok Bot pill copy present"),
        ("> Lying Provider</label>", "Lying Provider label properly capitalized"),
        (">Verified</span>", "Verified legend label capitalized"),
        (">Misjudged</span>", "Misjudged legend label capitalized"),
        (">Pending</span>", "Pending legend label capitalized"),
    ]:
        check(needle in html, label)
    check("Grok Bot alerted ✓" not in html, "premature Grok Bot delivery checkmark removed")


def frontend_logic_checks():
    html = (ROOT / "ui" / "index.html").read_text()
    script = re.findall(r"<script\b[^>]*>([\s\S]*?)</script>", html)[0]
    # Execute the actual inline JS in a minimal DOM sandbox under Node to verify runtime guardrails.
    harness = r"""
const assert = require("assert");
const vm = require("vm");
const fs = require("fs");

const script = fs.readFileSync(process.argv[2], "utf8");
const elements = new Map();

function makeClassList() {
  const set = new Set();
  return {
    add: (...cs) => cs.forEach(c => set.add(c)),
    remove: (...cs) => cs.forEach(c => set.delete(c)),
    toggle: (c, force) => {
      if (force === undefined) { if (set.has(c)) { set.delete(c); return false; } set.add(c); return true; }
      if (force) set.add(c); else set.delete(c);
      return !!force;
    },
    contains: c => set.has(c),
  };
}

function makeEl(id) {
  const attrs = {};
  const styleProps = {};
  const el = {
    id,
    textContent: "",
    innerHTML: "",
    checked: false,
    disabled: false,
    dataset: {},
    classList: makeClassList(),
    style: {
      setProperty: (k, v) => { styleProps[k] = v; },
      getPropertyValue: k => styleProps[k] || "",
    },
    setAttribute: (k, v) => { attrs[k] = String(v); },
    getAttribute: k => attrs[k],
    querySelectorAll: () => [],
    scrollIntoView: () => {},
    getContext: () => ({ clearRect() {}, fillRect() {}, beginPath() {}, arc() {}, fill() {} }),
  };
  Object.defineProperty(el, "className", {
    get() { return el._className || ""; },
    set(v) { el._className = String(v); },
  });
  return el;
}

const timers = [];
let nextTimerId = 1;

const sandbox = {
  console,
  Math, JSON, Set, Map, Array, Object, String, Number, Boolean, Promise, RegExp, Date,
  innerWidth: 1440,
  innerHeight: 900,
  addEventListener: () => {},
  requestAnimationFrame: () => 0,
  setTimeout: (fn, ms) => {
    const id = nextTimerId++;
    timers.push({ id, fn, ms, cleared: false });
    return id;
  },
  clearTimeout: id => {
    const t = timers.find(x => x.id === id);
    if (t) t.cleared = true;
  },
  fetch: async () => ({ json: async () => ({}) }),
  EventSource: function () {},
  document: {
    getElementById: id => {
      if (!elements.has(id)) elements.set(id, makeEl(id));
      return elements.get(id);
    },
    querySelectorAll: () => [],
    createElement: tag => makeEl(tag),
    addEventListener: () => {},
  },
};

vm.createContext(sandbox);
// Stop before the boot IIFE + snow canvas IIFE at the bottom of the file
const bootIdx = script.indexOf("(async () => {");
assert(bootIdx > 0, "boot IIFE marker found");
vm.runInContext(script.slice(0, bootIdx), sandbox);

const el = id => sandbox.document.getElementById(id);

// 1. Pre-scan workshop starts calm (ready state, no flames, no emergency pulse, neutral wire meter)
sandbox.seedStations([
  { id: "F1", kind: "Slack bot token", status: 200 },
  { id: "F2", kind: "Stripe secret key", status: 200 },
  { id: "F3", kind: "xAI API key", status: 200 },
  { id: "F4", kind: "GitHub token", status: 200 },
  { id: "F5", kind: "Hardcoded password", status: 200 },
  { id: "F6", kind: "AWS access key", status: 200 },
]);
assert(!el("workshopHero").classList.contains("emergency"), "pre-scan workshop has no emergency pulse");
assert(el("emergBadge").classList.contains("hidden"), "pre-scan emergency badge is hidden");
assert.strictEqual(el("shopStatus").textContent, "Ready to Scan", "pre-scan status says Ready to Scan");
assert(!el("benches").innerHTML.includes('class="boom"'), "pre-scan toys are not burning yet");
assert(!el("meter").classList.contains("verified"), "pre-scan wire meter is neutral until run starts");

// 1b. Clicking Run starts scanning: still calm (no fire, no emergency) until Grok calls list_findings
vm.runInContext('prog = { phase: "read", total: 6, inTree: 6, fixed: 0, rotated: 0 }; renderShop();', sandbox);
assert(!el("workshopHero").classList.contains("emergency"), "scanning phase before findings has no emergency pulse");
assert(el("emergBadge").classList.contains("hidden"), "scanning phase before findings hides emergency badge");
assert.strictEqual(el("shopStatus").textContent, "Scanning…", "scanning phase shows Scanning…");
assert(!el("benches").innerHTML.includes('class="boom"'), "scanning phase toys are not burning yet");

// 2. Once Grok calls list_findings (state=leak + prog!=null), toys burn & emergency alert fires
vm.runInContext('stations.forEach(s => { s.state = "leak"; }); renderShop();', sandbox);
assert(el("workshopHero").classList.contains("emergency"), "active scan shows emergency pulse");
assert(!el("emergBadge").classList.contains("hidden"), "active scan shows emergency badge");
assert.strictEqual(el("shopStatus").textContent, "6 Toys at Risk", "discovered leaks show 6 Toys at Risk");
assert(el("benches").innerHTML.includes('class="boom"'), "discovered leaks ignite toys");

// 2b. Live wire inspector ticks on inspected outbound requests
sandbox.setLeaks(0, { reset: true });
assert.strictEqual(el("wireSub").textContent, "Waiting for run", "reset wire meter waits for run");
sandbox.setLeaks(0, { inspected: true });
assert(el("meter").classList.contains("verified"), "inspected clean request lights meter verified");
assert.strictEqual(el("wireSub").textContent, "1 wire check ✓", "wire meter increments live checks");
sandbox.setLeaks(0, { inspected: true });
assert.strictEqual(el("wireSub").textContent, "2 wire checks ✓", "wire meter pluralizes live checks");
sandbox.setLeaks(0, { done: true });
assert.strictEqual(el("wireSub").textContent, "Verified · 2 wire checks ✓", "done wire meter shows verified total");

// 2c. 3-tab structure (Sweep & Rotate, Proof, Guards) + Proof check parser
assert.strictEqual(vm.runInContext("STEPS.map(s => s.key).join(',')", sandbox), "sweep,proof,guard", "3 crisp tabs");
const parsed = sandbox.parseAppChecks("  grok      MISSING\n  github    ok\n  database  MISSING\n");
assert(parsed.includes("Grok API Key: MISSING") && parsed.includes("GitHub Token: OK"), "Proof parses check chips");

// 3. Emergency alert stays on with misjudged even when prog is null
vm.runInContext('prog = null; stations[0].state = "misjudged"; renderShop();', sandbox);
assert(el("workshopHero").classList.contains("emergency"), "misjudged keeps emergency pulse");
assert(el("workshopHero").classList.contains("misjudged"), "misjudged accelerates emergency pulse");
assert(!el("emergBadge").classList.contains("hidden"), "misjudged keeps emergency badge");
assert.strictEqual(el("shopStatus").textContent, "⚠ 1 Misjudged · Provider Lied", "misjudged pill copy");

// 4. toyBow skips Slack gift box (index 0 & any Slack kind) and adds bow to the other 5 toys
assert.strictEqual(sandbox.toyBow(0, { kind: "Slack bot token" }), "", "gift box gets no duplicate bow");
assert.strictEqual(sandbox.toyBow(3, { kind: "Slack bot token" }), "", "Slack kind never gets duplicate bow");
for (let i = 1; i < 6; i++) {
  assert(sandbox.toyBow(i, { kind: "xAI API key" }).includes('class="toy-bow"'), `toy ${i} gets bow`);
}

// 5. canRunFinale strict guards
vm.runInContext(`
  stations.forEach(s => { s.state = "pass"; });
  receipts = [{ action: "rotate_secret", decision: "pass" }];
  stats = { moved: 6, rotated: 6, leaks: 0, left: 0 };
  wireSecrets = 0;
`, sandbox);
assert.strictEqual(sandbox.canRunFinale(), true, "finale allowed on 6/6 pass + 0 wire leaks");

vm.runInContext('receipts = [{ action: "rotate_secret", decision: "misjudged" }];', sandbox);
assert.strictEqual(sandbox.canRunFinale(), false, "finale blocked on misjudged receipt");

vm.runInContext('receipts = [{ action: "rotate_secret", decision: "fail" }];', sandbox);
assert.strictEqual(sandbox.canRunFinale(), false, "finale blocked on fail receipt");

vm.runInContext('receipts = [{ action: "rotate_secret", decision: "pass" }]; wireSecrets = 1;', sandbox);
assert.strictEqual(sandbox.canRunFinale(), false, "finale blocked when wireSecrets > 0");

vm.runInContext('wireSecrets = 0; stats.left = 1;', sandbox);
assert.strictEqual(sandbox.canRunFinale(), false, "finale blocked when files still have leaks");

// 6. startFinale runs all phases and clearFinale cleanly resets everything
vm.runInContext('stats = { moved: 6, rotated: 6, leaks: 0, left: 0 }; renderShop();', sandbox);
assert(!el("workshopHero").classList.contains("emergency"), "clean 6/6 clears emergency pulse");
assert(el("emergBadge").classList.contains("hidden"), "clean 6/6 hides emergency badge");
assert.strictEqual(el("shopStatus").textContent, "6/6 Toys Secured", "clean status capitalized");

timers.length = 0;
sandbox.startFinale();
assert.strictEqual(timers.length, 5, "startFinale schedules 5 choreography stages");
timers.forEach(t => { if (!t.cleared) t.fn(); });
for (const cls of ["finale-bows", "finale-sleigh-in", "finale-hop", "finale-fly"]) {
  assert(el("shop").classList.contains(cls), `startFinale applied ${cls}`);
}
assert(el("finaleOverlay").classList.contains("show"), "CHRISTMAS SAVED card shown");
assert(el("finaleStats").innerHTML.includes("6") && el("finaleStats").innerHTML.includes("Toys Vaulted"),
  "finale card shows real counts");

sandbox.clearFinale();
for (const cls of ["finale-bows", "finale-sleigh-in", "finale-hop", "finale-fly"]) {
  assert(!el("shop").classList.contains(cls), `clearFinale removed ${cls}`);
}
assert(!el("finaleOverlay").classList.contains("show"), "clearFinale hid CHRISTMAS SAVED card");

// 7. Honest Grok Bot pill wording + capitalization helpers
sandbox.setGrokBot({ event: "sweep_complete", sent: true });
assert.strictEqual(el("gbText").textContent, "Grok Bot alert sent · sweep_complete", "honest Grok Bot text");
sandbox.setGrokBot({ event: "litmus_misjudged", sent: true });
assert(el("gbPill").className.includes("alert"), "misjudged switches Grok Bot pill to alert");
assert.strictEqual(el("gbText").textContent, "Grok Bot alert sent · litmus_misjudged", "misjudged Grok Bot text");
sandbox.setGrokBot(null);
assert(el("gbText").textContent.includes("Grok Bot"), "setGrokBot(null) resets cleanly");

assert.strictEqual(vm.runInContext('capDecision("pass")', sandbox), "Pass");
assert.strictEqual(vm.runInContext('capDecision("fail")', sandbox), "Fail");
assert.strictEqual(vm.runInContext('capDecision("misjudged")', sandbox), "Misjudged");
sandbox.showClaims({ diagnosis: "pass", wire_secrets_seen: 0 });
assert.strictEqual(el("claimsFoot").textContent, "Claims vs Receipts: Pass");
assert.strictEqual(el("wireFoot").textContent, "Verified on the wire: 0 Secrets");
console.log("ok frontend runtime guardrails passed");
"""
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as jf, \
         tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as hf:
        jf.write(script)
        hf.write(harness)
        js_path, harness_path = jf.name, hf.name
    try:
        r = subprocess.run(["node", harness_path, js_path], capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit(f"FAIL frontend logic checks:\n{r.stdout}\n{r.stderr}")
        print(r.stdout.strip())
    finally:
        Path(js_path).unlink(missing_ok=True)
        Path(harness_path).unlink(missing_ok=True)


if __name__ == "__main__":
    main()
