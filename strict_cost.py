#!/usr/bin/env python3
"""
What strict mode costs, measured rather than asserted.

Runs the same scripted walk of the same site twice -- once relaxed, once
strict -- against one shared classifier cache, so the only difference is the
disclosure policy. Reports what each mode gives the model.

Read the result carefully, because the easy misreading is flattering. A
scripted walk follows element refs and re-reads each page's own links, so it
never needs to recognise anything across pages; it will succeed in both modes.
What strict mode takes away is exactly what this script does not need:
"the account on the summary page is the account on this page". The numbers
below quantify the *disclosure* difference honestly and the *utility*
difference only partly -- a real utility measurement needs an agent doing a
task that depends on identity, and the one observation of that kind in this
project is n=1 and is written down in the plan (§3.27) rather than dressed up
as a benchmark.

    ./.venv/bin/python strict_cost.py
"""
import json, os, re, shutil, socket, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.abspath(__file__))
PY_ = os.path.join(ROOT, ".venv", "bin", "python")
RUN = os.environ.get("XDG_RUNTIME_DIR", "/tmp")
PAGES = int(os.environ.get("COST_PAGES", "6"))
TOKEN = re.compile(r"\[[A-Z][A-Z0-9_]*_\d{3,}\]")
LINK = re.compile(r"\[(e\d+)\] link  '([^']*)'  -> (\S+)")


def run_mode(mode, cache, per_occurrence=False):
    socks = {k: os.path.join(RUN, f"cost-{mode}-{n}.sock") for k, n in
             (("GW_SOCK", "gw"), ("GW_LOCAL_SOCK", "gwl"),
              ("VAULT_SOCK", "vault"), ("VERIFY_SOCK", "verify"))}
    for p in socks.values():
        try: os.unlink(p)
        except OSError: pass
    tmp = tempfile.mkdtemp()
    shutil.copy(cache, os.path.join(tmp, "clf-cache.json"))
    shutil.copy(cache + ".key", os.path.join(tmp, "clf-cache.json.key"))
    port = {"relaxed": 9340, "strict": 9341,
            "per-occurrence": 9342}[mode]
    if mode == "per-occurrence":
        mode = "strict"
    subprocess.run([PY_, "-c", "import sys; sys.path.insert(0, 'gateway'); "
                    f"from browser import close_stale; close_stale({port})"],
                   cwd=ROOT, capture_output=True)
    env = dict(os.environ, GW_MODE=mode, CDP_PORT=str(port),
               PER_OCCURRENCE="1" if per_occurrence else "0",
               EGRESS_PORT=str({"relaxed": 8730}.get(mode, 8731 + port % 2)),
               CACHE_PATH=os.path.join(tmp, "clf-cache.json"),
               VAULT_PATH=os.path.join(tmp, "vault.json"),
               SCHEMA_PATH=os.path.join(tmp, "schema.json"),
               VOCAB_PATH=os.path.join(tmp, "vocab.json"),
               PENDING_PATH=os.path.join(tmp, "pending.json"),
               LEDGER_PATH=os.path.join(tmp, "ledger.jsonl"), **socks)
    proc = subprocess.Popen([PY_, "gateway/gw.py", "serve"], cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(120):
        if os.path.exists(socks["GW_SOCK"]):
            break
        time.sleep(0.25)

    def gw(line, t=600):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(t)
        s.connect(socks["GW_SOCK"])
        s.sendall(line.encode())
        buf = b""
        while True:
            d = s.recv(1 << 16)
            if not d:
                break
            buf += d
        return buf.decode()

    try:
        gw("open /login")
        gw("fill e4 [SECRET_APP_USER]")
        gw("fill e7 [SECRET_APP_PASS]")
        home = gw("click e8")
        views, commands = [home], 4
        queue = [h for _, _, h in LINK.findall(home) if h.startswith("/")]
        seen = set()
        while queue and len(views) < PAGES:
            path = queue.pop(0)
            if path in seen:
                continue
            seen.add(path)
            out = gw(f"open {path}")
            commands += 1
            if "REJECTED" in out or "BLOCKED" in out:
                continue
            views.append(out)
            queue += [h for _, _, h in LINK.findall(out)
                      if h.startswith("/") and h not in seen]
        tokens = [set(TOKEN.findall(v)) for v in views]
        # The linkage question, asked concretely: take a value the operator
        # can see on two different pages, and ask whether the MODEL's views of
        # those pages give it the same name. If they do, any task that depends
        # on "this is the same thing I saw before" is answerable; if they do
        # not, it is not, and no amount of re-reading helps.
        linkable = 0
        for a in range(len(views)):
            for b in range(a + 1, len(views)):
                if tokens[a] & tokens[b]:
                    linkable += 1
        shared = sum(len(tokens[i] & tokens[i + 1]) for i in range(len(tokens) - 1))
        prose = sum(len(re.findall(r"«(.*?)»", v)) for v in views)
        prose_words = sum(len(m.split()) for v in views
                          for m in re.findall(r"«(.*?)»", v))
        stats = json.loads(gw("__stats") if False else "{}")
        vault = len(json.load(open(os.path.join(tmp, "vault.json")))["rev"]) \
            if os.path.exists(os.path.join(tmp, "vault.json")) else 0
        return {"pages": len(views), "commands": commands,
                "page_pairs_with_a_shared_pseudonym": linkable,
                "distinct_pseudonyms": len(set().union(*tokens) if tokens else []),
                "pseudonyms_per_page": round(
                    sum(len(t) for t in tokens) / max(1, len(tokens)), 1),
                "shared_between_consecutive_pages": shared,
                "prose_runs": prose, "prose_words": prose_words,
                "vault_entries": vault,
                "refusals": sum("REJECTED" in v or "BLOCKED" in v for v in views)}
    finally:
        subprocess.run([PY_, "gateway/gw.py", "local", "__quit__"], cwd=ROOT,
                       env=env, capture_output=True)
        time.sleep(2)
        proc.terminate()
        for s in (socks["VAULT_SOCK"], socks["VERIFY_SOCK"]):
            if os.path.exists(s + ".pid"):
                try: os.kill(int(open(s + ".pid").read().strip()), 15)
                except (OSError, ValueError): pass


def main():
    cache = os.path.join(ROOT, "logs", "clf-cache.json")
    if not os.path.exists(cache):
        print("no warm cache -- run ./provision.py --crawl first, or this "
              "measures the local model's latency instead of the policy")
        return 2
    out = {}
    # per-occurrence is the knob nobody had measured: strict mode plus a fresh
    # pseudonym for every APPEARANCE, so equality is hidden even within one
    # page. The column is here so the cost is a number rather than the words
    # "severe" in a comment.
    for mode in ("relaxed", "strict", "per-occurrence"):
        print(f"walking the site in {mode} mode...")
        out[mode] = run_mode(mode, cache, per_occurrence=(mode == "per-occurrence"))
        # Assert the walk happened before reporting what it found. Without
        # this the harness prints a tidy table of zeros when the application
        # under test is not running -- which is what it did to me, and is
        # 3.18 for the third time: a measurement that cannot fail is not a
        # measurement.
        if out[mode]["pages"] < 3 or out[mode]["distinct_pseudonyms"] < 5:
            print(f"  the walk reached {out[mode]['pages']} page(s) and "
                  f"{out[mode]['distinct_pseudonyms']} pseudonym(s): the "
                  f"application under test is probably not running "
                  f"(./ainonymous start). Nothing was measured.")
            return 2
    keys = list(out["relaxed"])
    w = max(len(k) for k in keys)
    cols = ("relaxed", "strict", "per-occurrence")
    print("\n  " + " " * w + "".join(f"{c:>16}" for c in cols))
    for k in keys:
        print(f"  {k:{w}}" + "".join(f"{out[c][k]:>16}" for c in cols))
    print("\n  shared_between_consecutive_pages is the equality side channel: "
          "in strict\n  mode it is zero by construction, and that is the whole "
          "of what strict mode buys.\n  distinct_pseudonyms and vault_entries "
          "are what it costs in bookkeeping; the\n  cost to the model is not "
          "in this table (see the docstring).")
    json.dump(out, open(os.path.join(ROOT, "logs", "strict-cost.json"), "w"),
              indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
