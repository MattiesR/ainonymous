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
PY_ = os.path.join(ROOT, ".venv", "bin", "python")
RUN = os.environ.get("XDG_RUNTIME_DIR", "/tmp")
SOCKS = {"GW_SOCK": os.path.join(RUN, "live-gw.sock"),
         "GW_LOCAL_SOCK": os.path.join(RUN, "live-gwl.sock"),
         "VAULT_SOCK": os.path.join(RUN, "live-vault.sock"),
         "VERIFY_SOCK": os.path.join(RUN, "live-verify.sock")}
PORTS = {"EGRESS_PORT": "8729", "CDP_PORT": "9345"}
LINK = re.compile(r"\[(e\d+)\] link  '([^']*)'  -> (\S+)")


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
    for p in SOCKS.values():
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
    proc = subprocess.Popen([PY_, "gateway/gw.py", "serve"], cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(200):
        if os.path.exists(SOCKS["GW_SOCK"]):
            break
        time.sleep(0.25)

    def gw(line, sock=None, t=300):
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

    seen, queue, views = set(), [path], []
    blocks = rejects = robots = 0
    t0 = time.time()
    while queue and len(views) < pages:
        p = queue.pop(0)
        if p in seen:
            continue
        seen.add(p)
        out = gw(f"open {p}")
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

    eg = gw("__egress", SOCKS["GW_LOCAL_SOCK"])
    man = json.loads(gw("__manifest", SOCKS["GW_LOCAL_SOCK"]) or "{}")
    hosts = sorted({h for h, _ in re.findall(r"refused (\w+) to (\S+)", eg)} |
                   {m for m in re.findall(r"refused \w+ to (\S+)", eg)})
    print(" " * 60, end="\r")
    print(f"pages reached        : {len(views)}")
    print(f"egress blocks        : {blocks}"
          + ("" if not blocks else "   <-- OUR output carried plaintext"))
    print(f"verifier rejections  : {rejects}"
          + ("" if not rejects else "   <-- the encoder and the grammar disagree"))
    print(f"robots refusals      : {robots}")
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
    return 1 if (blocks or rejects or not views) else 0


if __name__ == "__main__":
    sys.exit(main())
