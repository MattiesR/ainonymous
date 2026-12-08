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
d = tempfile.mkdtemp()
r = Registry(os.path.join(d, "vocab.json"), os.path.join(d, "pending.json"))

check("verified header is approved", r.consider("case_id", det), True)
check("  and is remembered", r.allows("case_id"), True)
check("unverified header is refused", r.consider("Margot Lambrechts", det), False)
check("  and is queued for review", "Margot Lambrechts" in r.pending, True)
check("  and is NOT approved", r.allows("Margot Lambrechts"), False)

# an operator may promote one by hand; the page may never promote itself
r2 = Registry(os.path.join(d, "vocab.json"), os.path.join(d, "pending.json"))
check("approvals survive a restart", r2.allows("case_id"), True)
check("pending survives a restart", "Margot Lambrechts" in r2.pending, True)
r2.approved.add("Date of birth")
check("operator may approve prose by hand", r2.allows("Date of birth"), True)

print(f"\n{'all vocabulary cases behaved as specified' if not fails else str(fails) + ' FAILED'}")
sys.exit(1 if fails else 0)
