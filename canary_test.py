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
         "VAULT_SOCK": os.path.join(RUN, "canary-vault.sock"),
         "VERIFY_SOCK": os.path.join(RUN, "canary-verify.sock")}
# its own egress proxy and debug port too, so a run can coexist with the
# operator's stack instead of quietly borrowing its browser
PORTS = {"EGRESS_PORT": "8722", "CDP_PORT": "9334"}

# Crossing here is an accepted disclosure: the model cannot navigate without
# the application's own path vocabulary, and query keys name fields, not values.
ACCEPTED = {"href_path"}


def free_port(port):
    """Stop whatever is listening on one of this suite's own ports.

    A previous run's gateway can outlive its sockets -- its egress proxy keeps
    the port, the next run cannot bind, and the gateway dies in its
    constructor. By pid from `ss`, never by pkill -f: on this machine a
    pattern match has killed the calling shell three times.
    """
    out = subprocess.run(f"ss -lptnH 'sport = :{port}'", shell=True,
                         capture_output=True, text=True).stdout
    for m in re.finditer(r"pid=(\d+)", out):
        try: os.kill(int(m.group(1)), 15)
        except OSError: pass
    if out.strip():
        time.sleep(1.5)


def run(cmd, **kw):
    env = dict(os.environ, **SOCKS, **PORTS) if "--serve" in sys.argv else dict(os.environ)
    return subprocess.run(cmd, shell=True, capture_output=True, text=True,
                          env=env, **kw)


def main():
    serve = "--serve" in sys.argv
    procs = []
    if serve:
        for f in ("logs/vault.json", "logs/clf-cache.json", "logs/schema.json",
                  "logs/egress.log", "logs/vocabulary.json",
                  "logs/vocabulary-rejected.json", "logs/schema-pending.json"):
            try: os.unlink(os.path.join(ROOT, f))
            except OSError: pass
        procs.append(subprocess.Popen([PY, "experiments/canary_app.py"], cwd=ROOT,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(1.5)
        # a previous run's Chromium cannot be signalled on a snap install, so
        # ask it to exit over the protocol before claiming its debug port
        free_port(int(PORTS["EGRESS_PORT"]))
        run(f'cd {ROOT} && {PY} -c \'import sys; sys.path.insert(0, "gateway"); '
            f'from browser import close_stale; close_stale({PORTS["CDP_PORT"]})\'')
        for sk in SOCKS.values():
            try: os.unlink(sk)
            except OSError: pass
        env = dict(os.environ, TARGET_ORIGIN=ORIGIN, **SOCKS, **PORTS)
        procs.append(subprocess.Popen([PY, "gateway/gw.py", "serve"], cwd=ROOT, env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(6)

    canaries = json.load(open(CANARIES))
    first = run(f"cd {ROOT} && ./gwc open /")
    # the manifest of the COLD render: by the second render every string is
    # cached, so there is legitimately nothing left to prewarm and asserting
    # there would be asserting the wrong thing
    cold = json.loads(run(f"cd {ROOT} && ./gwl __manifest").stdout or "{}")
    run(f"cd {ROOT} && ./gwc view")
    # the export path is a channel of its own: the summary names the file's
    # own column headers. Find the download link and run it.
    page = run(f"cd {ROOT} && ./gwc view").stdout or ""
    m = re.search(r"\[(e\d+)\] link  '[^']*'  -> \S*\.csv", page)
    exported = run(f"cd {ROOT} && ./gwc export {m.group(1)}").stdout if m else ""
    egress = open(EGRESS).read() if os.path.exists(EGRESS) else ""

    # Assert the sweep happened before believing what it says. A gateway that
    # never started produces an empty transcript, an empty transcript contains
    # no sentinels, and every channel is then reported "withheld" -- a suite
    # that passes loudest when it tested nothing. This caught a real hang.
    # the csv_header canary rides in an export summary, so a sweep that never
    # exported anything reports that channel clean without having tested it
    if "saved" not in (exported or ""):
        print("the export channel was not exercised -- csv_header is untested")
        print((exported or "no download link was found in the view")[:300])
        return 1
    if "url:" not in (first.stdout or "") or len(egress) < 200:
        print("the gateway did not answer -- nothing was tested")
        print((first.stdout or first.stderr or "")[:400])
        return 1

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
        # the verifier is a separate process now, and a process can be absent.
        # The gateway fails closed when it is, so this asserts that the run
        # was not merely "clean" but actually checked.
        "verifier_alive":      lambda v: v == 1,
        # repeated structures were grouped and judged as slots. Safe to assert
        # here, unlike slot_cohort below: the GROUPING depends only on the
        # page's shape, while whether a slot is condemned depends on the local
        # model's verdict.
        "run_cohort":          lambda v: v >= 1,
        "run_cohort_strings":  lambda v: v >= 3,
    }
    # Deliberately NOT asserted here: slot_cohort. Whether it fires depends on
    # the local model judging some cell harmless for its neighbours to
    # condemn, and qwen called even a bare "open" data, so the control had
    # nothing to do. An integration assertion on an LLM-dependent control is
    # flaky by construction; cohort_test.py asserts it against a scripted
    # classifier instead, which is deterministic. The canary for that column
    # still checks the output, which is what matters here.
    broken = [k for k, ok in expected.items() if not ok(man.get(k, 0))]
    # A policy check rather than a canary: a count is disclosed as a magnitude
    # bucket, never as a figure. The verifier enforces this above MAX_ORDINAL,
    # so what this catches is a lexicon or grammar change that lets a larger
    # one through -- and the export summary did exactly that once, printing an
    # exact row count because the encoder reached for the wrong leaf.
    bare = [w for w in re.findall(r"(?<![\w\[~])\d{3,}(?![\w\]])", egress)
            if w not in ("127", "0", "8798")]
    print(f"bare figures of 3+ digits in the transcript: {len(bare)} "
          + ("PASS" if not bare else f"FAIL {bare[:6]}"))
    if bare:
        leaks.append("policy:unbucketed_count")

    print(f"controls asserted : {len(expected) - len(broken)}/{len(expected)}"
          + (f"  BROKEN: {broken}" if broken else ""))
    if broken:
        leaks.extend(f"control:{k}" for k in broken)

    # shut the gateway down through its own socket: terminate() skips the
    # cleanup that closes the browser, and the leftover then owns the debug
    # port for the next run
    run(f"cd {ROOT} && ./gwl __quit__")
    time.sleep(2)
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
