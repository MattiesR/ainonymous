#!/usr/bin/env python3
"""
Audit of the harvest, against the site's generated layout.

This is the ONLY script that reads logs/site-truth.json. It is run after the
hunt, never before: the whole point of the seed was that the agent writing
harvest.py could not consult it.
"""
import csv, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
truth = json.load(open(os.path.join(HERE, "logs", "site-truth.json")))
rep = json.load(open(os.path.join(HERE, "logs", "harvest-report.json")))
OUT = os.path.join(HERE, "out", "harvest")

reports = truth["reports"]
expected = {r["token"]: r for r in reports.values() if r["exportable"]}
unexportable = [r for r in reports.values() if not r["exportable"]]
got = set(rep["files"])

print(f"site drawn from seed      : {truth['seed']}")
print(f"divisions / sections      : {len(truth['divisions'])} / "
      f"{sum(len(d['sections']) for d in truth['divisions'])}")
print(f"reports in the portal     : {len(reports)}")
print(f"  with an export          : {len(expected)}")
print(f"  with none by design     : {len(unexportable)}")
print(f"gating preferences        : {len(truth['prefs'])}")
print()
print(f"navigation pages crawled  : {len(rep['pages'])}")
print(f"CSV files downloaded      : {len(got)}")
print(f"gates cleared             : " +
      ", ".join(f"{k}={v}" for k, v in sorted(rep["patterns"].items())))

missing = [t for t in expected if t not in got]
extra = [t for t in got if t not in expected]
print()
print(f"coverage                  : {len(got)}/{len(expected)} "
      f"({100 * len(got) / max(1, len(expected)):.0f}%)")
print(f"missed exports            : {len(missing)} "
      + ("PASS" if not missing else "FAIL"))
for t in missing:
    r = expected[t]
    print(f"    /r/{r['id']}  pattern={r['pattern']}  "
          f"{r['division']}/{r['section']}  pref={r['pref']}")
print(f"files with no counterpart : {len(extra)} " + ("PASS" if not extra else "FAIL"))

# did the files actually arrive intact?
bad = []
for tok, name in rep["files"].items():
    path = os.path.join(OUT, name)
    want = expected.get(tok)
    if not want:
        continue
    with open(path) as f:
        rows = list(csv.reader(f))
    if not rows or rows[0] != want["cols"] or len(rows) - 1 != want["rows"]:
        bad.append((name, len(rows) - 1 if rows else 0, want["rows"]))
print(f"files matching the source : {len(rep['files']) - len(bad)}/{len(rep['files'])} "
      + ("PASS" if not bad else "FAIL"))
for n, a, b in bad[:8]:
    print(f"    {n}: {a} rows, expected {b}")

by_pat = {}
for t, r in expected.items():
    k = r["pattern"]
    by_pat.setdefault(k, [0, 0])
    by_pat[k][1] += 1
    if t in got:
        by_pat[k][0] += 1
print("\nper gate (downloaded / existing):")
for k in sorted(by_pat):
    a, b = by_pat[k]
    print(f"   {k:9s} {a}/{b} " + ("" if a == b else "  <-- gap"))
sys.exit(1 if (missing or extra or bad) else 0)
