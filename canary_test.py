#!/usr/bin/env python3
"""
E2 runner -- does any channel hand page content to the model?

Starts the canary corpus, drives the gateway over it, and reports per channel
whether that channel's sentinel appears in the egress transcript. Channels
listed in ACCEPTED are documented disclosures (application structure); every
other crossing is a finding.

    ./canary_test.py          # expects the gateway already running
    ./canary_test.py --serve  # starts corpus + gateway itself
"""
import json, os, re, subprocess, sys, time

ROOT = os.path.dirname(os.path.abspath(__file__))
CANARIES = os.path.join(ROOT, "experiments", "canaries.json")
EGRESS = os.path.join(ROOT, "logs", "egress.log")
PY = os.path.join(ROOT, ".venv", "bin", "python")
ORIGIN = "http://127.0.0.1:8798"

# Crossing here is an accepted disclosure: the model cannot navigate without
# the application's own path vocabulary, and query keys name fields, not values.
ACCEPTED = {"href_path"}


def run(cmd, **kw):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)


def main():
    serve = "--serve" in sys.argv
    procs = []
    if serve:
        for f in ("logs/vault.json", "logs/clf-cache.json", "logs/schema.json",
                  "logs/egress.log", "logs/vocabulary.json",
                  "logs/schema-pending.json"):
            try: os.unlink(os.path.join(ROOT, f))
            except OSError: pass
        procs.append(subprocess.Popen([PY, "experiments/canary_app.py"], cwd=ROOT,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(1.5)
        env = dict(os.environ, TARGET_ORIGIN=ORIGIN)
        procs.append(subprocess.Popen([PY, "gateway/gw.py", "serve"], cwd=ROOT, env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(6)

    canaries = json.load(open(CANARIES))
    run(f"cd {ROOT} && ./gwc open /")
    run(f"cd {ROOT} && ./gwc view")
    egress = open(EGRESS).read() if os.path.exists(EGRESS) else ""

    print(f"{'channel':20s} {'sentinel':22s} verdict")
    print("-" * 62)
    leaks, accepted_crossings = [], []
    for ch, val in sorted(canaries.items()):
        forms = {val, val.replace(" ", "-"), val.replace(" ", "-").lower(),
                 val.replace(" ", "+")}
        crossed = any(f in egress for f in forms)
        if crossed and ch in ACCEPTED:
            verdict, bucket = "crossed (accepted)", accepted_crossings
            bucket.append(ch)
        elif crossed:
            verdict, bucket = "CROSSED  <-- finding", leaks
            bucket.append(ch)
        else:
            verdict = "withheld"
        print(f"{ch:20s} {val:22s} {verdict}")

    print("-" * 62)
    print(f"channels tested : {len(canaries)}")
    print(f"withheld        : {len(canaries) - len(leaks) - len(accepted_crossings)}")
    print(f"accepted        : {len(accepted_crossings)} {accepted_crossings}")
    print(f"findings        : {len(leaks)} {leaks}")

    for p in procs:
        p.terminate()
    return 1 if leaks else 0


if __name__ == "__main__":
    sys.exit(main())
