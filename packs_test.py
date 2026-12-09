#!/usr/bin/env python3
"""
Every detector against its own vectors, and every pack against over-redaction.

Three checks per detector:

  examples   must match, and pass the validator if there is one
  counter    must NOT be claimed by that detector
  kind       the match must still be claimed as the kind it is filed under
             when the pack is loaded the way it is deployed -- alongside
             `base`, since no deployment runs a locale pack alone. Otherwise a
             pack adds a pattern that a broader one in `base` keeps shadowing,
             and the deployment believes it has a BE_NN detector while every
             national number is still pseudonymised as a NUMBER. That is what
             this check found, for five detectors across three packs.

And one per pack: a short list of ordinary interface strings that must produce
no detector hit at all. A detector library is judged by both error directions;
a pattern that redacts the page's furniture gets switched off (§3.9), and a
switched-off detector protects nothing.
"""
import json, os, sys, glob

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "gateway"))
import detectors as DT                      # noqa: E402

# Interface furniture. Nothing here is data, in any deployment.
FURNITURE = ["Export CSV", "Page 1 of 3", "Download", "Sign in", "Dashboard",
             "Next", "Previous", "Filter", "Apply", "Clear", "case_id",
             "reporter_email", "Showing 1 of 3", "v2.1.4", "UTF-8",
             "Monthly Close", "No results", "Sort by", "Columns", "Reset"]

fails = 0


def check(name, cond, note=""):
    global fails
    fails += 0 if cond else 1
    print(f"  {'PASS' if cond else 'FAIL'}  {name:46s} {note}")


packs = sorted(os.path.basename(p)[:-5] for p in glob.glob(
    os.path.join(ROOT, "gateway", "packs", "*.json")))
print(f"packs: {', '.join(packs)}\n")

for pack in packs:
    loaded = DT.load(["base", pack] if pack != "base" else ["base"])
    own = [d for d in loaded if d.pack == pack]
    print(f"{pack}: {len(own)} detector(s)")
    for d in own:
        if not d.examples:
            check(f"{d.kind} ships examples", False, "none given")
            continue
        missed = [e for e in d.examples
                  if not any(m.group(0) and d.accepts(m.group(0))
                             for m in d.rx.finditer(e))]
        check(f"{d.kind} matches its examples", not missed, f"missed {missed}")

        claimed = [c for c in d.counter
                   if any(d.accepts(m.group(0)) for m in d.rx.finditer(c))]
        check(f"{d.kind} rejects its counter-examples", not claimed,
              f"claimed {claimed}")

        # the kind must survive the pack set as deployed: base plus this one.
        # A generic base kind giving way to a specific one is the point, so
        # base's own detectors are checked against base alone.
        wrong = []
        for e in d.examples:
            kinds = {k for _, _, k, _ in DT.regex_hits(e, loaded)}
            if d.kind not in kinds:
                wrong.append((e, sorted(kinds)))
        check(f"{d.kind} survives alongside base", not wrong, f"{wrong[:1]}")

    hits = {f: DT.regex_hits(f, loaded) for f in FURNITURE}
    noisy = {f: [(k, v) for _, _, k, v in h] for f, h in hits.items() if h}
    check(f"{pack} leaves interface furniture alone", not noisy,
          f"{list(noisy.items())[:2]}")

print(f"\n{'PASS' if not fails else 'FAIL'}: {fails} failing check(s)")
raise SystemExit(1 if fails else 0)
