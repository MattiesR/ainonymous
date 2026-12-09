#!/usr/bin/env python3
"""
Warm-cache provisioning: pay the first visit once per deployment.

The local model judges every string it has not seen before, and a cold page
costs minutes (§3.9 -- and latency is a security property, because people turn
off what gets in the way). Nothing about that work is per-session: an
application's own furniture is the same next week. So it can be done once,
reviewed, and reused.

    ./provision.py --crawl [depth]   walk the site through the gateway, warming
                                     the classifier cache for every string on it
    ./provision.py --pack            write a reviewable pack of what it learned
    ./provision.py --apply <pack>    load a pack on another install

What a pack contains, and what it deliberately does not:

  chrome    the strings the local model judged to be application furniture, in
            plaintext. That is safe to put in a file precisely because these
            are the strings the system is willing to show the remote model
            anyway -- and it is plaintext rather than digests so that a human
            can read it before trusting it.
  proposed  literals the registry approved locally. They arrive as PROPOSALS,
            into the review queue, never as approvals. A pack is a whitelist
            somebody else wrote, and taking it at face value would be §3.19
            with extra steps.

  NOT the vault (real values), NOT the DATA verdicts (which would be a list of
  this deployment's sensitive strings), NOT the classifier cache file itself
  (whose digests are keyed per deployment and meaningless elsewhere).
"""
import json, os, re, socket, subprocess, sys, time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "gateway"))
import config                                  # noqa: E402

LOGS = os.path.join(ROOT, "logs")
PACKS = os.path.join(ROOT, "provision")
SOCK = os.environ.get("GW_SOCK",
    os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp"), "privacy-gw.sock"))


def gw(line, timeout=600):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(SOCK)
    s.sendall(line.encode())
    buf = b""
    while True:
        d = s.recv(1 << 16)
        if not d:
            break
        buf += d
    return buf.decode()


def crawl(depth=2):
    """Walk the site through the gateway so every string gets judged once.

    Through the gateway on purpose, not with a separate crawler: the strings
    that need judging are exactly the ones the renderer asks about, and a
    crawler of my own would warm a slightly different set -- which is the kind
    of nearly-right that this project keeps finding.
    """
    # Start from where the session already is, not from "/": the application
    # serves its sign-in page at the root even when authenticated, so a crawl
    # that starts there warms the login form and nothing else -- which is
    # exactly what the first run of this did, cheerfully, in under a second.
    t0 = time.time()
    first = gw("view")
    seen, pages = set(), 1
    queue = [(h, 1) for _, _, h in re.findall(
        r"\[(e\d+)\] link  '([^']*)'  -> (\S+)", first) if h.startswith("/")]
    while queue:
        path, d = queue.pop(0)
        if path in seen or d > depth:
            continue
        seen.add(path)
        out = gw(f"open {path}")
        pages += 1
        if "REJECTED" in out or "BLOCKED" in out:
            print(f"  {path}: refused -- nothing learned from this page")
            continue
        for ref, label, href in re.findall(
                r"\[(e\d+)\] link  '([^']*)'  -> (\S+)", out):
            if href.startswith("/") and href not in seen:
                queue.append((href, d + 1))
        if pages % 5 == 0:
            print(f"  {pages} pages, {len(queue)} queued, "
                  f"{time.time() - t0:.0f}s")
    cache = json.load(open(os.path.join(LOGS, "clf-cache.json")))
    print(f"\n{pages} pages walked in {time.time() - t0:.0f}s; "
          f"{len(cache)} strings judged and cached")
    print("the next session with --warm pays none of that again")
    return 0


def pack():
    os.makedirs(PACKS, exist_ok=True)
    dec = {}
    path = os.path.join(LOGS, "decisions.jsonl")
    if not os.path.exists(path):
        print("no decisions recorded yet -- run --crawl first")
        return 1
    for line in open(path):
        try:
            d = json.loads(line)
        except Exception:
            continue
        # last verdict wins, and only the model's own verdicts: a detector hit
        # or a cohort rule is not a judgement about the string itself
        if d.get("by") == "qwen":
            dec[d["text"]] = d["class"]
    chrome = sorted(t for t, c in dec.items() if c == "CHROME")
    approved = []
    for f in ("vocabulary.json", "schema.json"):
        p = os.path.join(LOGS, f)
        if os.path.exists(p):
            try:
                approved += [x for x in json.load(open(p)) if isinstance(x, str)]
            except Exception:
                pass
    # The origin's own host and port are configuration, not vocabulary: the
    # receiving deployment seeds its own, and shipping ours only invites a
    # reviewer to approve another site's address. The first pack carried
    # 127.0.0.1, 8711 and -- left over from a test run -- 8798.
    host = config.ORIGIN.split("://")[-1]
    config_words = {host, host.split(":")[0]} | set(host.split(":")[1:])
    def is_address(a):
        return (a in config_words or re.fullmatch(r"\d{2,5}", a)
                or re.fullmatch(r"[\d.]+(:\d+)?", a)
                or re.fullmatch(r"[\w.-]+:\d+", a))

    # not just THIS origin's address: no host or port belongs in a vocabulary
    # pack at all, and a stale one from another deployment's test run (8798,
    # in the first pack this produced) is worse than useless
    approved = [a for a in approved if not is_address(a)]
    name = re.sub(r"[^a-z0-9]+", "-", config.ORIGIN.lower()).strip("-")
    out = os.path.join(PACKS, f"{name}.json")
    json.dump({
        "origin": config.ORIGIN,
        "model": os.environ.get("SCRUB_MODEL", "qwen3:8b"),
        "created": time.strftime("%Y-%m-%d"),
        "note": ("Reviewable provisioning pack. `chrome` holds strings the "
                 "local model judged to be application furniture -- the "
                 "strings this system is willing to show the remote model, "
                 "which is why they are plaintext here. `proposed` holds "
                 "literals approved on the machine that produced this pack; "
                 "--apply puts them in the REVIEW QUEUE, not in the "
                 "whitelist. Read both before trusting either."),
        "chrome": chrome,
        "proposed": sorted(set(approved)),
    }, open(out, "w"), indent=1, ensure_ascii=False)
    print(f"wrote {out}")
    print(f"  {len(chrome)} chrome strings, {len(set(approved))} proposed literals")
    print(f"  no vault values, no DATA verdicts, no cache digests")
    print(f"  {len(dec) - len(chrome)} DATA verdicts were left out on purpose")
    return 0


def apply(path):
    p = json.load(open(path))
    print(f"pack for {p['origin']} ({p.get('created')}, model {p.get('model')})")
    if p["origin"] != config.ORIGIN:
        print(f"  WARNING: this deployment's origin is {config.ORIGIN}. A pack "
              f"from another site describes another site's furniture.")
    from scrubber import LocalClassifier
    clf = LocalClassifier(os.path.join(LOGS, "clf-cache.json"))
    added = 0
    for text in p.get("chrome", []):
        k = clf._key(text)
        if k not in clf.cache:
            clf.cache[k] = ["CHROME", "OTHER"]
            added += 1
    clf._save()
    print(f"  {added} verdicts loaded into the local cache "
          f"(keyed for this machine)")

    # proposals go to the review queue, not to the whitelist
    pending_path = os.path.join(LOGS, "schema-pending.json")
    try:
        pending = json.load(open(pending_path))
    except Exception:
        pending = {}
    if isinstance(pending, list):
        pending = {k: [] for k in pending}
    n = 0
    for lit in p.get("proposed", []):
        ctx = pending.setdefault(lit, [])
        tag = f"pack:{os.path.basename(path)}"
        if tag not in ctx:
            ctx.append(tag)
            n += 1
    json.dump(pending, open(pending_path, "w"), indent=1, sort_keys=True)
    print(f"  {n} literals proposed for review -- NOT approved. "
          f"Run ./review.py")
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["--crawl"]:
        sys.exit(crawl(int(args[1]) if len(args) > 1 else 2))
    if args[:1] == ["--pack"]:
        sys.exit(pack())
    if args[:1] == ["--apply"] and len(args) > 1:
        sys.exit(apply(args[1]))
    print(__doc__)
    sys.exit(2)
