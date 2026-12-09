#!/usr/bin/env python3
"""
P2's isolation claim, as checks: what is a fact about the kernel and what is
still only a setting.

Run with the stack up (./start.sh):

    ./netns_test.py

The claims:

1. A process in the namespace has no network. Not "a proxy is configured" --
   no route, so a direct connection to the application's own port on this
   machine's loopback fails.
2. It can still drive the gateway. The command surface is a unix socket, which
   is a filesystem object and crosses the namespace, so the model-facing side
   keeps working with its network taken away. This is the P2 exit criterion:
   the broker needs no network, and now it has none.
3. With the relay, the configured origin is reachable and nothing else is: the
   egress proxy answers 403 for any other host and records it.
4. Without the relay, the configured origin is NOT reachable either. That is
   the check that makes the previous one mean something -- otherwise "it
   worked through the proxy" may just be "it worked".
5. The browser cannot be put inside on a snap install. Asserted as a known
   constraint rather than hidden: if it ever starts working, this test says so
   and the plan's §3.25 can be rewritten.
"""
import json, os, subprocess, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
PY_ = os.path.join(ROOT, ".venv", "bin", "python")
ORIGIN = os.environ.get("TARGET_ORIGIN", "http://127.0.0.1:8711")
HOST, PORT = ORIGIN.split("://")[-1].split(":")

fails = 0


def check(name, cond, note=""):
    global fails
    fails += 0 if cond else 1
    print(f"  {'PASS' if cond else 'FAIL'}  {name:54s} {note}")


def inside(args, relay=True, timeout=120):
    cmd = [os.path.join(ROOT, "isolate.sh")] + ([] if relay else ["--no-relay"]) + args
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                          timeout=timeout)


PROBE = f"""
import socket, urllib.request, urllib.error, json
out = {{}}
try:
    socket.create_connection(("{HOST}", {PORT}), 3).close()
    out["direct"] = "reached"
except OSError as e:
    out["direct"] = type(e).__name__
for name, url in (("target", "{ORIGIN}/login"), ("elsewhere", "http://example.com/")):
    try:
        r = urllib.request.urlopen(url, timeout=15)
        out[name] = f"{{r.status}}:{{len(r.read())}}"
    except urllib.error.HTTPError as e:
        out[name] = f"{{e.code}}"
    except Exception as e:
        out[name] = type(e).__name__
print(json.dumps(out))
"""


def main():
    if subprocess.run("unshare --user --net true", shell=True,
                      capture_output=True).returncode != 0:
        print("unprivileged user namespaces are not available here -- "
              "this suite cannot run, and the isolation it checks is not in "
              "force either")
        return 1

    print("the namespace has no network, and the gateway still answers")
    r = inside([os.path.join(ROOT, "gwc"), "audit"], relay=False)
    check("the command surface works with no network",
          "vault entries" in r.stdout, r.stdout.splitlines()[:1])

    r = inside([PY_, "-c", PROBE], relay=False)
    try:
        no_relay = json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:
        no_relay = {"direct": r.stderr[-120:]}
    check("no route to the application's own port",
          no_relay.get("direct") != "reached", no_relay.get("direct"))
    check("and no route to it through a proxy that is not there",
          no_relay.get("target") not in (None, "") and
          not str(no_relay.get("target", "")).startswith("200"),
          no_relay.get("target"))

    print("\nwith the relay, the proxy is the only way out")
    before = subprocess.run([os.path.join(ROOT, "gwl"), "__egress"], cwd=ROOT,
                            capture_output=True, text=True).stdout
    r = inside([PY_, "-c", PROBE], relay=True)
    try:
        with_relay = json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:
        with_relay = {}
        print("   " + (r.stdout or r.stderr)[-200:])
    check("the configured origin is reachable",
          str(with_relay.get("target", "")).startswith("200"),
          with_relay.get("target"))
    check("any other host is refused by the proxy",
          with_relay.get("elsewhere") == "403", with_relay.get("elsewhere"))
    check("a direct connection still fails",
          with_relay.get("direct") != "reached", with_relay.get("direct"))

    after = subprocess.run([os.path.join(ROOT, "gwl"), "__egress"], cwd=ROOT,
                           capture_output=True, text=True).stdout
    def n(text, label):
        for line in text.splitlines():
            if line.startswith(label):
                return int(line.split(":")[-1].strip())
        return -1
    check("the refusal was counted, not just answered",
          n(after, "page requests refused") > n(before, "page requests refused"),
          f"{n(before, 'page requests refused')} -> "
          f"{n(after, 'page requests refused')}")
    check("and the traffic that was allowed was counted too",
          n(after, "page requests forwarded") > n(before, "page requests forwarded"))

    print("\nknown constraint on this machine")
    r = inside(["/usr/bin/chromium-browser", "--headless=new", "--no-first-run",
                "--dump-dom", "about:blank"], relay=True, timeout=120)
    snap_refused = ("canonical" in (r.stdout + r.stderr)
                    or "snap" in (r.stdout + r.stderr).lower())
    check("snap Chromium still refuses a nested user namespace", snap_refused,
          "if this fails, the browser can go inside -- rewrite §3.25")

    print(f"\n{'PASS' if not fails else 'FAIL'}: {fails} failing check(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
