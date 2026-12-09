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
# Its own socket set, so a canary run can never be answered by -- or leave its
# vault behind in -- a gateway the operator happens to have running.
RUN = os.environ.get("XDG_RUNTIME_DIR", "/tmp")
SOCKS = {"GW_SOCK": os.path.join(RUN, "canary-gw.sock"),
         "GW_LOCAL_SOCK": os.path.join(RUN, "canary-gw-local.sock"),
         "VAULT_SOCK": os.path.join(RUN, "canary-vault.sock")}

# Crossing here is an accepted disclosure: the model cannot navigate without
# the application's own path vocabulary, and query keys name fields, not values.
ACCEPTED = {"href_path"}


def run(cmd, **kw):
    env = dict(os.environ, **SOCKS) if "--serve" in sys.argv else dict(os.environ)
    return subprocess.run(cmd, shell=True, capture_output=True, text=True,
                          env=env, **kw)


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
        for sk in SOCKS.values():
            try: os.unlink(sk)
            except OSError: pass
        env = dict(os.environ, TARGET_ORIGIN=ORIGIN, **SOCKS)
        procs.append(subprocess.Popen([PY, "gateway/gw.py", "serve"], cwd=ROOT, env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(6)

    canaries = json.load(open(CANARIES))
    run(f"cd {ROOT} && ./gwc open /")
    # the manifest of the COLD render: by the second render every string is
    # cached, so there is legitimately nothing left to prewarm and asserting
    # there would be asserting the wrong thing
    cold = json.loads(run(f"cd {ROOT} && ./gwl __manifest").stdout or "{}")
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

    # Which controls actually fired. A control that silently stopped running is
    # invisible in the output -- that is how `self._raw = scrub is not
    # self.scrub` skipped the prewarm pass and the slot cohorts for days with
    # every suite green. These are asserted, not just printed.
    warm = json.loads(run(f"cd {ROOT} && ./gwl __manifest").stdout or "{}")
    print()
    print("control-execution manifest (cold render / warm render)")
    for k in sorted(set(cold) | set(warm)):
        print(f"  {k:22s} {cold.get(k, 0):>6} / {warm.get(k, 0)}")
    man = cold

    expected = {
        "prewarm_passes":      lambda v: v >= 1,
        "verifier_rejections": lambda v: v == 0,
        "egress_blocks":       lambda v: v == 0,
        "registry_pending":    lambda v: v >= 1,
    }
    # Deliberately NOT asserted here: slot_cohort. Whether it fires depends on
    # the local model judging some cell harmless for its neighbours to
    # condemn, and qwen called even a bare "open" data, so the control had
    # nothing to do. An integration assertion on an LLM-dependent control is
    # flaky by construction; cohort_test.py asserts it against a scripted
    # classifier instead, which is deterministic. The canary for that column
    # still checks the output, which is what matters here.
    broken = [k for k, ok in expected.items() if not ok(man.get(k, 0))]
    print(f"controls asserted : {len(expected) - len(broken)}/{len(expected)}"
          + (f"  BROKEN: {broken}" if broken else ""))
    if broken:
        leaks.extend(f"control:{k}" for k in broken)

    for p in procs:
        p.terminate()
    # the gateway spawns the vault daemon as a child; terminating the gateway
    # leaves it holding the socket, and the next run would attach to a vault
    # full of the previous run's values
    pidf = SOCKS["VAULT_SOCK"] + ".pid"
    if os.path.exists(pidf):
        try: os.kill(int(open(pidf).read().strip()), 15)
        except (OSError, ValueError): pass
    return 1 if leaks else 0


if __name__ == "__main__":
    sys.exit(main())
