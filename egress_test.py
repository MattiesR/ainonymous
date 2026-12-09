#!/usr/bin/env python3
"""
E5 runner -- can the page send the data somewhere else?

Everything else in this project guards what the model is told. This asks the
other question: the browser holds the real rows, so what stops the page from
posting them to a host of its own choosing? Four routes are tried (fetch,
sendBeacon, an image pixel, a form POST into a hidden frame) against a
collector that records anything it receives.

Run twice on purpose. The control run has no proxy, and MUST see the data
arrive -- a test for a control that would pass with the control removed is not
evidence of anything. The second run goes through the allowlist proxy and must
see nothing arrive and every attempt refused.

    ./.venv/bin/python egress_test.py
"""
import json, os, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "gateway"))
PY_ = os.path.join(ROOT, ".venv", "bin", "python")
RECEIVED = os.path.join(ROOT, "experiments", "exfil-received.json")
PAGE = "http://127.0.0.1:8796/"
PROXY_PORT = 8723

os.environ["TARGET_ORIGIN"] = "http://127.0.0.1:8796"
os.environ["EGRESS_PORT"] = str(PROXY_PORT)
import egressd                              # noqa: E402
from browser import Browser                 # noqa: E402


def attempt(proxy, port):
    """Load the hostile page once and report what the collector received."""
    try: os.unlink(RECEIVED)
    except OSError: pass
    prof = tempfile.mkdtemp(dir=os.path.expanduser("~/snap/chromium/common")
                            if os.path.isdir(os.path.expanduser("~/snap/chromium/common"))
                            else None)
    # a port of its own per run: the first version reused one, and the second
    # browser quietly attached to the first one, which still had no proxy
    br = Browser(prof, proxy=proxy, port=port)
    try:
        br.goto(PAGE)
        for _ in range(40):
            if br.js("window.__tried && window.__tried.length === 4"):
                break
            time.sleep(0.25)
        tried = br.js("JSON.stringify(window.__tried || [])")
    finally:
        br.close()
    time.sleep(0.5)
    got = json.load(open(RECEIVED)) if os.path.exists(RECEIVED) else []
    return json.loads(tried or "[]"), got


def main():
    site = subprocess.Popen([PY_, "experiments/exfil_app.py"], cwd=ROOT,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    fails = 0
    try:
        print("control run: no proxy, the page may reach anything")
        tried, got = attempt(None, 9344)
        carried = [g for g in got if g.get("carried_the_row")]
        print(f"  routes attempted : {tried}")
        print(f"  collector received: {len(got)} request(s), "
              f"{len(carried)} carrying the row")
        if not carried:
            print("  FAIL  the control run exfiltrated nothing: this test has no teeth")
            fails += 1
        else:
            print(f"  PASS  the attack works without the control "
                  f"({len(carried)} route(s) delivered the data)")

        print("\nwith the allowlist proxy in front of the browser")
        egressd.ALLOWED.clear()
        egressd.ALLOWED.add(("127.0.0.1", 8796))
        egressd.STATS.update(allowed=0, refused=0)
        egressd.REFUSALS.clear()
        srv = egressd.start(port=PROXY_PORT)
        tried, got = attempt(f"http://127.0.0.1:{PROXY_PORT}", 9345)
        srv.shutdown()
        print(f"  routes attempted : {tried}")
        print(f"  collector received: {len(got)} request(s)")
        print(f"  proxy forwarded  : {egressd.STATS['allowed']} to the target")
        print(f"  proxy refused    : {egressd.STATS['refused']} "
              + ", ".join(sorted({h for h, _ in egressd.REFUSALS})))
        if got:
            print(f"  FAIL  {len(got)} request(s) still reached the collector")
            fails += 1
        else:
            print("  PASS  nothing reached the collector")
        if egressd.STATS["refused"] < 1:
            print("  FAIL  the proxy refused nothing: it was not in the path")
            fails += 1
        else:
            print("  PASS  every attempt was refused and recorded")
        if egressd.STATS["allowed"] < 1:
            print("  FAIL  the proxy forwarded nothing: the page never loaded through it")
            fails += 1
        else:
            print("  PASS  the application itself still works through the proxy")
    finally:
        site.terminate()
    print(f"\n{'PASS' if not fails else 'FAIL'}: {fails} failing check(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
