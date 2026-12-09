#!/usr/bin/env python3
"""
Strict mode: what it closes, what it costs, and that it is really on.

Relaxed mode gives a value one pseudonym for the session. That is what makes
the view workable -- the model can tell that the account on the summary page is
the account on the detail page -- and it is also a side channel: equality,
frequency and co-occurrence are facts about the data, and they cross even
though no string crosses. On a small population they can be enough on their
own.

Strict mode re-pseudonymises every value on every snapshot. These checks hold
it to that, and to the three other things it changes (ordinals off, a
k-anonymity floor on counts, a tighter prose cap) -- and, just as important,
hold relaxed mode to NOT doing them, because a mode that is silently always on
is not a mode.

The unit half runs against the vault and the grammar directly. The live half
starts a gateway in strict mode on its own sockets and compares two real
renders of one page.

    ./strict_test.py            # unit only
    ./strict_test.py --serve    # and the live renders (needs the app up)
"""
import json, os, re, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "gateway"))
PY_ = os.path.join(ROOT, ".venv", "bin", "python")
RUN = os.environ.get("XDG_RUNTIME_DIR", "/tmp")

from vault import Vault                      # noqa: E402
import doc as D                               # noqa: E402

fails = 0


def check(name, cond, note=""):
    global fails
    fails += 0 if cond else 1
    print(f"  {'PASS' if cond else 'FAIL'}  {name:52s} {note}")


def new_vault(**kw):
    return Vault(os.path.join(tempfile.mkdtemp(), "v.json"), **kw)


print("the equality side channel")
r = new_vault()
a1 = r.token_for("PERSON", "Ingrid Vandenberghe")
r.new_epoch()
a2 = r.token_for("PERSON", "Ingrid Vandenberghe")
check("relaxed: one pseudonym for the session", a1 == a2, a1)
check("  so the model can link pages -- and so can an observer",
      r.known("Ingrid Vandenberghe") == a1)

v = new_vault(strict=True)
b1 = v.token_for("PERSON", "Ingrid Vandenberghe")
v.new_epoch()
b2 = v.token_for("PERSON", "Ingrid Vandenberghe")
check("strict: a new pseudonym每 snapshot".replace("每", " every "), b1 != b2,
      f"{b1} then {b2}")
check("  both still rehydrate, so navigation survives",
      v.rehydrate(b1) == v.rehydrate(b2) == "Ingrid Vandenberghe")
check("  the verdict stays sticky across the change",
      v.held("Ingrid Vandenberghe") and v.known("Ingrid Vandenberghe") == b2)
c1 = v.token_for("PERSON", "Ingrid Vandenberghe")
check("  and within one snapshot it is stable", c1 == b2,
      "a column of six identical values reads as one value, not six")

o = new_vault(strict=True, per_occurrence=True)
d1 = o.token_for("PERSON", "Ingrid Vandenberghe")
d2 = o.token_for("PERSON", "Ingrid Vandenberghe")
check("per-occurrence: even one page shows no equality", d1 != d2,
      f"{d1} then {d2} -- off by default, the cost is severe")
check("  and both still rehydrate",
      o.rehydrate(d1) == o.rehydrate(d2) == "Ingrid Vandenberghe")

print("\nwhat else strict mode changes")
G_relaxed = D.Grammar(lexicon={"rows"}, max_ordinal=99, k_anon=0)
G_strict = D.Grammar(lexicon={"rows"}, max_ordinal=0, k_anon=5)
check("relaxed: a small count is an ordinal",
      G_relaxed.ordinal(3).text() == "3")
raised = False
try:
    G_strict.ordinal(3)
except D.Unrepresentable:
    raised = True
check("strict: there are no ordinals", raised,
      "a page number is a figure about this deployment too")
check("relaxed: three rows is a magnitude",
      G_relaxed.magnitude(3).text() == "[MAG_1e0]")
check("strict: three rows is below the floor",
      G_strict.magnitude(3).text() == "[FEW]",
      "[MAG_1e0] says 'between one and nine people'")
check("  and a large count still carries its magnitude",
      G_strict.magnitude(12000).text() == "[MAG_1e4]")

print("\nthe mode is configuration, and both sides must agree")
for mode, expect in (("relaxed", {"max_ordinal": 99, "k_anon": 0}),
                     ("strict", {"max_ordinal": 0, "k_anon": 5})):
    out = subprocess.run(
        [PY_, "-c", "import sys; sys.path.insert(0, 'gateway'); "
                    "import config, json; print(json.dumps(config.summary()))"],
        cwd=ROOT, capture_output=True, text=True,
        env=dict(os.environ, GW_MODE=mode)).stdout
    got = json.loads(out or "{}")
    check(f"{mode}: config says so", all(got.get(k) == v for k, v in expect.items())
          and got.get("mode") == mode, json.dumps(expect))

if "--serve" in sys.argv:
    print("\nlive: two renders of one page, in strict mode")
    socks = {"GW_SOCK": os.path.join(RUN, "strict-gw.sock"),
             "GW_LOCAL_SOCK": os.path.join(RUN, "strict-gw-local.sock"),
             "VAULT_SOCK": os.path.join(RUN, "strict-vault.sock"),
             "VERIFY_SOCK": os.path.join(RUN, "strict-verify.sock")}
    ports = {"EGRESS_PORT": "8726", "CDP_PORT": "9336"}
    env = dict(os.environ, GW_MODE="strict", **socks, **ports)
    subprocess.run(f"{PY_} -c 'import sys; sys.path.insert(0, \"gateway\"); "
                   f"from browser import close_stale; close_stale(9336)'",
                   shell=True, cwd=ROOT, capture_output=True)
    for p in list(socks.values()):
        try: os.unlink(p)
        except OSError: pass
    tmp = tempfile.mkdtemp()
    env.update(VAULT_PATH=os.path.join(tmp, "vault.json"),
               SCHEMA_PATH=os.path.join(tmp, "schema.json"),
               VOCAB_PATH=os.path.join(tmp, "vocab.json"),
               PENDING_PATH=os.path.join(tmp, "pending.json"),
               LEDGER_PATH=os.path.join(tmp, "ledger.jsonl"))
    proc = subprocess.Popen([PY_, "gateway/gw.py", "serve"], cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    time.sleep(8)

    def gw(line):
        return subprocess.run([os.path.join(ROOT, "gwc")] + line.split(),
                              cwd=ROOT, capture_output=True, text=True,
                              env=env, timeout=240).stdout

    one = gw("open /login")
    two = gw("view")
    toks = lambda t: set(re.findall(r"\[[A-Z][A-Z0-9_]*_\d{3,}\]", t))
    shared = toks(one) & toks(two)
    check("no pseudonym survives from one render to the next", not shared,
          f"{sorted(shared)[:3] if shared else 'none shared'}")
    check("both renders are still usable", "title:" in one and "title:" in two)
    check("neither was refused", "REJECTED" not in one + two
          and "BLOCKED" not in one + two)
    # the cost, stated as a number
    print(f"      pseudonyms in render 1: {len(toks(one))}, "
          f"render 2: {len(toks(two))}, shared: {len(shared)}")
    subprocess.run([os.path.join(ROOT, "gwl"), "__quit__"], cwd=ROOT, env=env,
                   capture_output=True)
    time.sleep(2)
    proc.terminate()
    for s in (socks["VAULT_SOCK"], socks["VERIFY_SOCK"]):
        if os.path.exists(s + ".pid"):
            try: os.kill(int(open(s + ".pid").read().strip()), 15)
            except (OSError, ValueError): pass

print(f"\n{'PASS' if not fails else 'FAIL'}: {fails} failing check(s)")
raise SystemExit(1 if fails else 0)
