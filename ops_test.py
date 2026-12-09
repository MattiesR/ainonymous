#!/usr/bin/env python3
"""
The operations layer, held to its claims.

A deployment is a file, a health check is an exit code, a rotation keeps the
chain verifiable, and re-identification leaves a record. Each of those is a
promise to an operator who has not read the source, so each gets a check.

    ./ops_test.py            unit-level
    ./ops_test.py --live     and the CLI against a running stack
"""
import json, os, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.abspath(__file__))
PY_ = os.path.join(ROOT, ".venv", "bin", "python")
sys.path.insert(0, os.path.join(ROOT, "gateway"))

fails = 0


def check(name, cond, note=""):
    global fails
    fails += 0 if cond else 1
    print(f"  {'PASS' if cond else 'FAIL'}  {name:52s} {note}")


def config_with(file_dict=None, **env):
    """Load gateway/config.py in a subprocess with this environment and file."""
    d = tempfile.mkdtemp()
    path = os.path.join(d, "deployment.json")
    if file_dict is not None:
        json.dump(file_dict, open(path, "w"))
    e = dict(os.environ, AINONYMOUS_CONFIG=path, **{k: str(v) for k, v in env.items()})
    for k in ("GW_MODE", "K_ANON", "MAX_ORDINAL", "DETECTOR_PACKS",
              "TARGET_ORIGIN", "MAX_PROSE_RUN"):
        if k not in env:
            e.pop(k, None)
    out = subprocess.run(
        [PY_, "-c", "import sys, json; sys.path.insert(0, 'gateway'); "
                    "import config; print(json.dumps(config.summary()))"],
        cwd=ROOT, env=e, capture_output=True, text=True)
    return json.loads(out.stdout or "{}")


print("a deployment is a file, and the environment still wins")
base = config_with(None)
check("with no file, the defaults apply",
      base.get("mode") == "relaxed" and base.get("packs") == "base", str(base.get("mode")))
f = config_with({"mode": "strict", "detector_packs": "base,common,be",
                 "origin": "https://app.example"})
check("the file is read", f.get("mode") == "strict"
      and f.get("packs") == "base,common,be"
      and f.get("origin") == "https://app.example", f.get("packs"))
check("  and strict mode's dependent settings follow it",
      f.get("k_anon") == 5 and f.get("max_ordinal") == 0,
      f"k_anon={f.get('k_anon')} max_ordinal={f.get('max_ordinal')}")
e = config_with({"mode": "strict"}, GW_MODE="relaxed")
check("the environment overrides the file", e.get("mode") == "relaxed")
check("  which is what makes a one-off test run possible",
      e.get("max_ordinal") == 99)
bad = subprocess.run([PY_, "-c", "import sys; sys.path.insert(0, 'gateway'); "
                                 "import config"], cwd=ROOT,
                     env=dict(os.environ, GW_MODE="loose"),
                     capture_output=True, text=True)
check("an unknown mode refuses to start", bad.returncode != 0,
      (bad.stderr or bad.stdout).strip().splitlines()[-1:][0][:60]
      if (bad.stderr or bad.stdout).strip() else "")

print("\nrotation keeps the whole history verifiable")
from ledger import Ledger, rotate, verify, verify_series   # noqa: E402
d = tempfile.mkdtemp()
p = os.path.join(d, "ledger.jsonl")
led = Ledger(p)
for i in range(4):
    led.append("emit", lines=i)
rotate(p)
led2 = Ledger(p)
for i in range(3):
    led2.append("emit", lines=i)
rotate(p)
led3 = Ledger(p)
led3.append("emit", lines=99)
n, probs = verify_series(p)
check("three files, one chain", n == 10 and not probs, f"{n} records {probs[:1]}")
check("  and the live file verifies on its own too", not verify(p)[1],
      "a rotated-into file starts with a record naming what it continues")
lines = open(p + ".2").read().splitlines()
open(p + ".2", "w").write("\n".join(lines[:-1]) + "\n")
n, probs = verify_series(p)
check("a record dropped from the OLDEST file is caught", len(probs) >= 1,
      probs[0][:58] if probs else "")
check("  and the file after it reports the broken join",
      any("does not continue" in x for x in probs))

if "--live" in sys.argv:
    print("\nthe CLI, against the running stack")
    def cli(*a, **kw):
        return subprocess.run([os.path.join(ROOT, "ainonymous")] + list(a),
                              cwd=ROOT, capture_output=True, text=True,
                              timeout=180, **kw)
    r = cli("status")
    check("status reports every process", r.returncode == 0
          and r.stdout.count("up  ") >= 6, f"{r.stdout.count('up  ')} up")
    r = cli("check")
    check("check exits 0 when healthy", r.returncode == 0,
          r.stdout.strip().splitlines()[-1] if r.stdout else "")
    r = cli("metrics")
    check("metrics are counters, with no values in them",
          "ainonymous_vault_entries" in r.stdout
          and "ainonymous_up 1" in r.stdout)
    # re-identification leaves a record
    before = sum(1 for l in open(os.path.join(ROOT, "logs", "ledger.jsonl"))
                 if '"reidentified"' in l)
    tok = None
    view = subprocess.run([os.path.join(ROOT, "gwc"), "view"], cwd=ROOT,
                          capture_output=True, text=True, timeout=180).stdout
    import re
    m = re.search(r"\[[A-Z][A-Z0-9_]*_\d{3,}\]", view)
    if m:
        tok = m.group(0)
        r = cli("whois", tok)
        check("whois resolves a pseudonym", "=" in r.stdout, r.stdout.splitlines()[0][:50])
        after = sum(1 for l in open(os.path.join(ROOT, "logs", "ledger.jsonl"))
                    if '"reidentified"' in l)
        check("  and the lookup is in the ledger", after == before + 1,
              f"{before} -> {after}")
    r = cli("whois", "[SECRET_APP_PASS]")
    check("a credential is never handed back",
          "never handed back" in r.stdout, r.stdout.splitlines()[0][:50])

print(f"\n{'PASS' if not fails else 'FAIL'}: {fails} failing check(s)")
raise SystemExit(1 if fails else 0)
