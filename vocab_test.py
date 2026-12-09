#!/usr/bin/env python3
"""
Which literals may cross the boundary verbatim (gateway/vocab.py).

Guards experiment E1: a page that controls its own markup put a name in a
<th>, and the gateway -- which treats column headers as schema so the model
can read a table -- handed it over verbatim. An allowlist populated from
untrusted input is not an allowlist.
"""
import os, sys, tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "gateway"))
from vocab import Registry, vocabulary_shape      # noqa: E402
from scrubber import regex_hits                   # noqa: E402

det = lambda s: bool(regex_hits(s))
fails = 0


def check(name, got, want):
    global fails
    ok = got == want
    fails += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name:54s} {got}")


# --- shape rules -------------------------------------------------------------
MAY = ["case_id", "amount_eur", "reporter_email", "total-eur", "amountEur",
       "created_at", "mrr_eur", "amount", "region", "updated", "format"]
MAY_NOT = ["Margot Lambrechts", "Ingrid", "Vandenberghe", "MargotLambrechts",
           "Date of birth", "ingrid@example-holdings.be", "BE71 0961 2345 6769",
           "CS-001", "1200", "+32 470 123 456", "Pays late, flagged twice."]

for s in MAY:
    check(f"schema-shaped may cross: {s!r}", vocabulary_shape(s, det), True)
for s in MAY_NOT:
    check(f"record-shaped may NOT cross: {s!r}", vocabulary_shape(s, det), False)

# the dangerous near-misses, spelled out
check("a bare word is not evidence ('Ingrid' ~ 'Region')",
      vocabulary_shape("Ingrid", det), False)
check("PascalCase is not evidence ('MargotLambrechts')",
      vocabulary_shape("MargotLambrechts", det), False)
check("whitespace always disqualifies", vocabulary_shape("Margot Lambrechts", det), False)

# --- registry behaviour ------------------------------------------------------
# Shape alone no longer approves anything: the canary corpus pushed
# "Calder-Winthrope" through a name= attribute, and kebab case would have waved
# it past. A literal must also recur, because a field name recurs across an
# application while an exfiltration payload is written once.
d = tempfile.mkdtemp()
r = Registry(os.path.join(d, "vocab.json"), os.path.join(d, "pending.json"))

check("shape-verified, first sighting: refused",
      r.consider("case_id", det, "/one"), False)
check("  same page again: still refused (one context)",
      r.consider("case_id", det, "/one"), False)
check("  second distinct page: approved",
      r.consider("case_id", det, "/two"), True)
check("  and is remembered", r.allows("case_id"), True)

check("a shipped safe word needs no corroboration",
      r.consider("amount", det, "/one"), True)

check("unverified literal is refused", r.consider("Margot Lambrechts", det, "/one"), False)
check("  and stays refused however often it recurs",
      any(r.consider("Margot Lambrechts", det, f"/p{i}") for i in range(5)), False)
check("  and is queued for review", "Margot Lambrechts" in r.pending, True)
check("  and is NOT approved", r.allows("Margot Lambrechts"), False)

# strict mode: shape never approves, only the operator does
rs = Registry(os.path.join(d, "s-vocab.json"), os.path.join(d, "s-pending.json"),
              strict=True)
check("strict mode refuses shape-verified literals",
      any(rs.consider("case_id", det, f"/p{i}") for i in range(4)), False)
rs.approved.add("case_id")
check("  operator approval still honoured in strict mode", rs.allows("case_id"), True)

# State survives a restart -- after a flush. The review queue is written on
# flush now rather than per candidate, because rewriting it whole for every
# literal on a page is quadratic in the literals on that page (§3.37). The
# vault flushes before anything is emitted, so in the running system the queue
# is on disk constantly; a caller using the registry directly has to say so.
r.flush()

r2 = Registry(os.path.join(d, "vocab.json"), os.path.join(d, "pending.json"))
check("approvals survive a restart", r2.allows("case_id"), True)
check("pending survives a restart", "Margot Lambrechts" in r2.pending, True)
check("  with the contexts that proposed it",
      len(r2.pending.get("Margot Lambrechts", [])) >= 2, True)
r2.approved.add("Date of birth")
check("operator may approve prose by hand", r2.allows("Date of birth"), True)

# the operator's refusal is permanent, and it reaches a running registry
r3 = Registry(os.path.join(d, "r-vocab.json"), os.path.join(d, "r-pending.json"))
check("a machine-shaped literal earns approval",
      any(r3.consider("batch_id", det, f"/p{i}") for i in range(3)), True)
import json, time
rej = os.path.join(d, "r-vocab-rejected.json")
json.dump(["run_id"], open(rej, "w"))
os.utime(rej, (time.time() + 1, time.time() + 1))   # make the change visible
check("a refused literal never earns approval",
      any(r3.consider("run_id", det, f"/p{i}") for i in range(4)), False)
check("  and refusing it does not disturb what was approved",
      r3.allows("batch_id"), True)
json.dump(["run_id", "batch_id"], open(rej, "w"))
os.utime(rej, (time.time() + 2, time.time() + 2))
check("the operator may withdraw an approval mid-session",
      r3.consider("batch_id", det, "/p9"), False)

print(f"\n{'all vocabulary cases behaved as specified' if not fails else str(fails) + ' FAILED'}")
sys.exit(1 if fails else 0)
