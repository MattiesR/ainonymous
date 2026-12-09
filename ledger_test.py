#!/usr/bin/env python3
"""
The audit ledger must make every edit visible.

An append-only log is only worth something if a reader can tell that nothing
was removed or rewritten. These cases are the ways a log gets quietly
laundered: a record edited to say something else, a record deleted, two
records swapped, a record appended by someone without the key, and the whole
tail truncated.
"""
import json, os, shutil, sys, tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gateway"))
from ledger import Ledger, verify            # noqa: E402

TMP = tempfile.mkdtemp()
GOOD = os.path.join(TMP, "ledger.jsonl")

led = Ledger(GOOD)
led.append("emit", lines=12, mac_of_view=led.digest("a view"))
led.append("verdict", verdict="accepted", problems=0)
led.append("mint", kind="PERSON", token="[PERSON_001]")
led.append("secret", token="[SECRET_APP_PASS]", allowed=True, ref="e7")
led.append("emit", lines=3, mac_of_view=led.digest("another view"))

cases, fails = [], 0


def case(name, mutate, expect_problem=True):
    global fails
    path = os.path.join(TMP, name.replace(" ", "_") + ".jsonl")
    shutil.copy(GOOD, path)
    shutil.copy(GOOD + ".key", path + ".key")
    # the head travels with the ledger: it is the anchor the chain is held to,
    # and a tamper case that drops it is testing a missing anchor, not a tamper
    shutil.copy(GOOD + ".head", path + ".head")
    recs = [json.loads(l) for l in open(path) if l.strip()]
    recs = mutate(recs)
    if recs is not None:
        with open(path, "w") as f:
            for r in recs:
                f.write(json.dumps(r, separators=(",", ":"), sort_keys=True) + "\n")
    n, problems = verify(path)
    ok = bool(problems) == expect_problem
    fails += 0 if ok else 1
    print(f"  {'PASS' if ok else 'FAIL'}  {name:34s} "
          f"{problems[0] if problems else f'{n} records, chain intact'}")


print("ledger tamper evidence")
case("untouched chain", lambda r: None, expect_problem=False)


def edit(recs):
    recs[1]["verdict"] = "accepted"          # it already was; rewrite anyway
    recs[1]["problems"] = 99
    return recs


case("a record's fields rewritten", edit)
case("a record deleted", lambda r: r[:2] + r[3:])
case("two records swapped", lambda r: r[:1] + [r[2], r[1]] + r[3:])
case("the tail truncated", lambda r: r[:3])



def forge(recs):
    r = dict(recs[-1])
    r["seq"] = r["seq"] + 1
    r["prev"] = r["mac"]
    r["mac"] = "f" * 64                      # no key, so no valid mac
    return recs + [r]


case("a record appended without the key", forge)


def restamp(recs):
    """The patient attacker: delete a record and re-link the chain by hand.
    Without the key the macs cannot be recomputed, so this still shows."""
    out = recs[:1] + recs[2:]
    for i, r in enumerate(out[1:], 2):
        r["seq"] = i
        r["prev"] = out[i - 2]["mac"]
    return out


case("a record deleted and the chain re-linked", restamp)

# the complete version of the truncation attack: the head is rewritten too, so
# the file set is self-consistent. Only an anchor from outside catches it.
tpath = os.path.join(TMP, "cut.jsonl")
shutil.copy(GOOD, tpath); shutil.copy(GOOD + ".key", tpath + ".key")
recs = [json.loads(l) for l in open(GOOD) if l.strip()]
with open(tpath, "w") as f:
    for r in recs[:3]:
        f.write(json.dumps(r, separators=(",", ":"), sort_keys=True) + "\n")
json.dump({"seq": recs[2]["seq"], "mac": recs[2]["mac"]}, open(tpath + ".head", "w"))
n, problems = verify(tpath)
anchored = verify(tpath, expect_head={"seq": recs[-1]["seq"], "mac": recs[-1]["mac"]})[1]
ok = not problems and bool(anchored)
fails += 0 if ok else 1
print(f"  {'PASS' if ok else 'FAIL'}  {'tail cut and head rewritten':34s} "
      f"{'invisible locally, caught by an off-box anchor' if ok else 'unexpected'}")

# and the live ledger keeps working across reopen -- a restarted gateway must
# continue the same chain, not start a second one
led2 = Ledger(GOOD)
led2.append("emit", lines=1, mac_of_view=led2.digest("after restart"))
n, problems = verify(GOOD)
ok = not problems and n == 6
fails += 0 if ok else 1
print(f"  {'PASS' if ok else 'FAIL'}  {'chain continues after reopen':34s} "
      f"{problems[0] if problems else f'{n} records, chain intact'}")

print(f"\n{'PASS' if not fails else 'FAIL'}: {fails} failing case(s)")
raise SystemExit(1 if fails else 0)
