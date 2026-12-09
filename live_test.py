#!/usr/bin/env python3
"""
Point the boundary at a real website and report what it did.

A generated test portal flatters this system: its markup is regular, its
vocabulary is small, and it was written by the same person as the renderer.
§3.11 is the finding that real sites break assumptions a mock app does not --
eight fixes came out of the first live run -- and this makes that experiment
repeatable rather than an afternoon.

    ./live_test.py https://example.org/some/path [pages]

It starts a gateway of its own against that origin, drives a handful of pages
through the pseudonymised views, and reports:

  pages reached           did the boundary let the model see anything at all
  egress blocks           our own output carried plaintext -- a bug in us
  verifier rejections     the encoder and the grammar disagreed -- also ours
  robots refusals         where the site asked automated clients not to go
  hosts refused           everything the page tried to reach that was not the
                          target: on a real site this is most of the page
  prose words             how much page-authored text crossed, marked

It is deliberately polite: a handful of GETs, no search, and the robots policy
is enforced by the gateway rather than by my care (gateway/robots.py).
"""
import json, os, re, socket, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "gateway"))
from messages import MSG                     # noqa: E402
PY_ = os.path.join(ROOT, ".venv", "bin", "python")
RUN = os.environ.get("XDG_RUNTIME_DIR", "/tmp")
SOCKS = {"GW_SOCK": os.path.join(RUN, "live-gw.sock"),
         "GW_LOCAL_SOCK": os.path.join(RUN, "live-gwl.sock"),
         "VAULT_SOCK": os.path.join(RUN, "live-vault.sock"),
         "VERIFY_SOCK": os.path.join(RUN, "live-verify.sock")}
PORTS = {"EGRESS_PORT": "8729", "CDP_PORT": "9345"}
LINK = re.compile(r"\[(e\d+)\] link  '([^']*)'  -> (\S+)")


def free_port(port):
    """Stop whatever still holds one of this runner's own ports.

    A previous run's gateway outlives its sockets and keeps the egress proxy
    port, so the next gateway dies in its constructor -- and every command
    then looks like a timeout. canary_test.py learned this already; this
    runner had to learn it again, and three successive "timeouts" were a
    stale process the whole time. By pid from `ss`, never by pkill -f.
    """
    out = subprocess.run(f"ss -lptnH 'sport = :{port}'", shell=True,
                         capture_output=True, text=True).stdout
    for m in re.finditer(r"pid=(\d+)", out):
        try: os.kill(int(m.group(1)), 15)
        except OSError: pass
    if out.strip():
        time.sleep(1.5)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    if not args:
        print(__doc__)
        return 2
    start = args[0]
    pages = int(args[1]) if len(args) > 1 and args[1].isdigit() else 8
    origin = "/".join(start.split("/")[:3])
    path = start[len(origin):] or "/"

    subprocess.run([PY_, "-c", "import sys; sys.path.insert(0, 'gateway'); "
                    f"from browser import close_stale; close_stale({PORTS['CDP_PORT']})"],
                   cwd=ROOT, capture_output=True)
    free_port(int(PORTS["EGRESS_PORT"]))
    for p in SOCKS.values():
        if os.path.exists(p + ".pid"):
            try: os.kill(int(open(p + ".pid").read().strip()), 15)
            except (OSError, ValueError): pass
        try: os.unlink(p)
        except OSError: pass
    tmp = tempfile.mkdtemp()
    env = dict(os.environ, TARGET_ORIGIN=origin, **SOCKS, **PORTS,
               DETECTOR_PACKS=os.environ.get("DETECTOR_PACKS", "base,common"),
               VAULT_PATH=os.path.join(tmp, "vault.json"),
               SCHEMA_PATH=os.path.join(tmp, "schema.json"),
               VOCAB_PATH=os.path.join(tmp, "vocab.json"),
               PENDING_PATH=os.path.join(tmp, "pending.json"),
               LEDGER_PATH=os.path.join(tmp, "ledger.jsonl"),
               CACHE_PATH=os.path.join(tmp, "clf-cache.json"))
    print(f"origin : {origin}\nstart  : {path}\npacks  : "
          f"{env['DETECTOR_PACKS']}\n")
    # Keep the gateway's stderr: a harness that cannot say why it got nothing
    # sends you looking in the wrong place. Mine reported "no answer within
    # 110s" for a gateway that had died in its constructor, and I spent that
    # time profiling a render that was never reached.
    errf = open(os.path.join(tempfile.mkdtemp(), "gw.err"), "w+")
    proc = subprocess.Popen([PY_, "gateway/gw.py", "serve"], cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=errf)
    for _ in range(200):
        if os.path.exists(SOCKS["GW_SOCK"]) or proc.poll() is not None:
            break
        time.sleep(0.25)
    if proc.poll() is not None:
        errf.flush(); errf.seek(0)
        print("the gateway did not start:\n  "
              + "\n  ".join(errf.read().strip().splitlines()[-4:]))
        return 1

    # A per-command bound, not just a per-run one. The budget was checked
    # between pages, and one real page blew straight past it: a gov.uk listing
    # has hundreds of strings and the local model judges them at roughly a
    # second each, so a single page can cost minutes and the run produced
    # nothing at all. 3.9 again -- latency is a property worth bounding, in the
    # harness as much as in the product.
    def gw(line, sock=None, t=None):
        t = t or float(os.environ.get("LIVE_PAGE_BUDGET", "120"))
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(t)
        s.connect(sock or SOCKS["GW_SOCK"])
        s.sendall(line.encode())
        buf = b""
        while True:
            d = s.recv(1 << 16)
            if not d:
                break
            buf += d
        return buf.decode(errors="replace")

    budget = float(os.environ.get("LIVE_BUDGET", "600"))
    seen, queue, views = set(), [path], []
    blocks = rejects = robots = 0
    slow, cost = [], []
    t0 = time.time()
    while queue and len(views) < pages:
        if time.time() - t0 > budget:
            print(f"\n  stopped after {budget:.0f}s (LIVE_BUDGET): reporting "
                  f"what {len(views)} page(s) showed")
            break
        p = queue.pop(0)
        if p in seen:
            continue
        seen.add(p)
        page_t0 = time.time()
        try:
            out = gw(f"open {p}")
        except (OSError, socket.timeout):
            print(f"\n  {p}: no answer within "
                  f"{os.environ.get('LIVE_PAGE_BUDGET', '120')}s -- a page "
                  f"this large costs minutes on a cold cache "
                  f"(./provision.py --crawl pays it once)")
            slow.append(p)
            continue
        cost.append((p, time.time() - page_t0))
        if "EGRESS BLOCKED" in out:
            blocks += 1
        elif "VERIFIER REJECTED" in out or "UNREACHABLE" in out:
            rejects += 1
        elif "robots.txt" in out:
            robots += 1
        else:
            views.append((p, out))
            for _, _, href in LINK.findall(out):
                if href.startswith("/") and href not in seen:
                    queue.append(href)
        print(f"  {len(views)}/{pages} pages, {len(queue)} queued, "
              f"{time.time() - t0:.0f}s", end="\r")

    # Does the site's own policy actually stop the model? Ask the gateway
    # which paths it holds as disallowed, then try one. Asserted here rather
    # than in robots_test.py because this is where a real policy exists -- and
    # the first version of this feature raised an AttributeError on the way to
    # the refusal, so the refusal message arrived as a generic error.
    # After a page timed out the gateway is still working on it -- it never
    # heard that the client gave up -- so every further command queues behind
    # the browser lock and times out too. The first version of this did
    # exactly that and ended in a traceback instead of a report, which is the
    # one thing a measurement harness must not do.
    rob = "" if slow else gw("__robots", SOCKS["GW_LOCAL_SOCK"])
    probe = ""
    for line in rob.splitlines():
        if line.startswith("disallowed prefixes:"):
            first = line.split(":", 1)[1].split(",")[0].strip()
            probe = first.replace("*", "x").rstrip("$")
    robots_enforced = None
    if probe:
        out = gw(f"open {probe}")
        # match on the named message, not on wording: this check looked for
        # "robots.txt" and kept reporting a working refusal as absent after
        # the sentence changed
        robots_enforced = MSG["robots"] in out

    try:
        eg = gw("__egress", SOCKS["GW_LOCAL_SOCK"], t=30)
        man = json.loads(gw("__manifest", SOCKS["GW_LOCAL_SOCK"], t=30) or "{}")
    except (OSError, socket.timeout, ValueError):
        eg, man = "(the gateway is still busy with the last page)", {}
    # the host, not the method: the first version of this captured "CONNECT"
    # and listed it as a host the page tried to reach
    hosts = sorted(set(re.findall(r"refused \w+ to (\S+)", eg)))
    print(" " * 60, end="\r")
    # Did the page render at all? A one-host allowlist breaks a site whose
    # markup arrives from a CDN, and "0 blocks, 0 rejections" on an empty
    # snapshot is the tidiest possible way to measure nothing (3.18).
    nodes = len(re.findall(r"^\[e\d+\]", views[0][1], re.M)) if views else 0
    print(f"pages reached        : {len(views)}")
    print(f"elements in view 1   : {nodes}"
          + ("" if nodes >= 5 else
             "   <-- the page did not render: a site whose markup or scripts "
             "come from another host needs that host allowlisted"))
    print(f"egress blocks        : {blocks}"
          + ("" if not blocks else "   <-- OUR output carried plaintext"))
    print(f"verifier rejections  : {rejects}"
          + ("" if not rejects else "   <-- the encoder and the grammar disagree"))
    print(f"robots refusals      : {robots}")
    if cost:
        print(f"seconds per page     : "
              + ", ".join(f"{c:.0f}" for _, c in cost)
              + "   (cold cache: every string judged by the local model)")
    if slow:
        print(f"pages that timed out : {len(slow)}")
    print(f"robots policy        : "
          f"{rob.splitlines()[0] if rob else '(not asked: see above)'}")
    if probe:
        print(f"  probe {probe!r}: "
              + ("refused, as the site asked" if robots_enforced
                 else "NOT REFUSED -- the policy is not being applied"))
    print(f"prose words (last)   : {man.get('prose_words')}")
    print(f"registry pending     : {man.get('registry_pending')}")
    for line in eg.splitlines()[:3]:
        print(f"  {line}")
    print(f"  hosts the page tried and the proxy refused: {len(hosts)}")
    for h in hosts[:8]:
        print(f"    {h}")
    if views:
        print(f"\nthe first view the model got, in full:\n")
        print("\n".join(views[0][1].splitlines()[:22]))

    gw("__quit__", SOCKS["GW_LOCAL_SOCK"])
    time.sleep(2)
    proc.terminate()
    for s in (SOCKS["VAULT_SOCK"], SOCKS["VERIFY_SOCK"]):
        if os.path.exists(s + ".pid"):
            try: os.kill(int(open(s + ".pid").read().strip()), 15)
            except (OSError, ValueError): pass
    return 1 if (blocks or rejects or not views
                 or robots_enforced is False) else 0


if __name__ == "__main__":
    sys.exit(main())
