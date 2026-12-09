#!/usr/bin/env python3
"""
P3's exit criterion: measure both error directions on a labelled corpus.

    ./.venv/bin/python quality_test.py              # detectors only, fast
    ./.venv/bin/python quality_test.py --full       # detectors + local model

Two numbers matter, and they are not symmetric.

  data-as-literal   a DATA string that crossed verbatim. Zero is required of
                    the deterministic stages -- detectors and registry -- and
                    a failure there is a bug with a patch. The classifier
                    stage is different: an 8B model judging one string will be
                    wrong sometimes, which is §1's whole argument, so its
                    residual is measured, bounded and published rather than
                    claimed to be zero. What a classifier miss costs is
                    bounded by the typed document: the string crosses as
                    marked prose, inside the word cap, counted in the
                    manifest. Bounded is not safe, and saying otherwise would
                    be the one claim this project must not make.
  over-redaction    a CHROME string pseudonymised anyway. Not a leak -- but
                    the model loses the page, the task gets harder, and the
                    operator starts turning things off (§3.9). A system nobody
                    can work with is a system nobody runs.

Both are reported per stage and per path. A column name does not go through
the classifier at all -- it goes through the registry, which approves it by
shape and corroboration -- so measuring headers on the classifier path reports
an over-redaction the real system does not have. The first run of this harness
did exactly that, and seven of its nine over-redactions were column names the
registry would have let through.

Reporting per stage matters because "the pipeline is 94% right" tells you
nothing about what to change. A detector that over-redacts is a pattern to
narrow; a classifier that over-redacts is a prompt or a model to change; and
the deny-by-default rule means every classifier failure lands in the
over-redaction column by construction, which is the trade this design makes
on purpose.

The corpus is in experiments/labelled.json and its labels are one person's
judgement -- mine. That is its main weakness, it is written on the file, and a
deployment should relabel it against its own data before believing the
numbers.
"""
import json, os, sys, tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "gateway"))

PACKS = os.environ.get("DETECTOR_PACKS", "base,common,be")
os.environ["DETECTOR_PACKS"] = PACKS

import detectors as DT                       # noqa: E402
from vault import Vault                      # noqa: E402

CORPUS = os.path.join(ROOT, "experiments", "labelled.json")
# Over-redaction we are prepared to ship. Measured first, then written down:
# setting a threshold before measuring is how a threshold becomes a target.
OVER_REDACTION_MAX = float(os.environ.get("OVER_REDACTION_MAX", "0.20"))
# The classifier's measured residual. Not a target to optimise towards: a
# number to watch, and to compare against after any change to the prompt, the
# model or the detector packs.
RESIDUAL_MAX = float(os.environ.get("RESIDUAL_MAX", "0.05"))


def main():
    full = "--full" in sys.argv
    corpus = json.load(open(CORPUS))
    rows = corpus["rows"]
    vault = Vault(os.path.join(tempfile.mkdtemp(), "vault.json"))

    # the registry, for the rows that take the header path
    from vocab import Registry
    tmp = tempfile.mkdtemp()
    reg = Registry(os.path.join(tmp, "vocab.json"),
                   os.path.join(tmp, "pending.json"))

    if full:
        from scrubber import LocalClassifier, scrub_text
        clf = LocalClassifier(os.path.join(tempfile.mkdtemp(), "cache.json"))
        clf.prewarm([r["text"] for r in rows if r.get("path") != "header"])

    results = []
    for r in rows:
        if r.get("path") == "header":
            # the registry's rule: machine-shaped AND sighted in two distinct
            # page contexts. Two sightings are offered here, so what this
            # measures is the rule itself, not whether this corpus happens to
            # repeat. A header seen on exactly one page is NOT approved, by
            # design (E1), and that is a deliberate cost.
            ok = reg.consider(r["text"], lambda x: bool(DT.regex_hits(x)),
                              context="/page/a")
            ok = ok or reg.consider(r["text"],
                                    lambda x: bool(DT.regex_hits(x)),
                                    context="/page/b")
            results.append({**r, "pseudonymised": not ok, "stage": "registry",
                            "kinds": [], "out": None})
            continue
        hits = DT.regex_hits(r["text"])
        covered = sum(e - s for s, e, _, _ in hits)
        detector_kinds = sorted({k for _, _, k, _ in hits})
        if full:
            out, n = scrub_text(r["text"], vault, clf)
            pseudonymised = bool(n)
            stage = ("detector" if hits else
                     "classifier" if pseudonymised else "-")
        else:
            # detectors alone: a string is only redacted if a pattern covers
            # essentially all of it, which is the honest reading of stage 1
            pseudonymised = bool(hits) and covered >= len(r["text"].strip()) * 0.9
            stage = "detector" if pseudonymised else "-"
            out = None
        results.append({**r, "pseudonymised": pseudonymised, "stage": stage,
                        "kinds": detector_kinds, "out": out})

    data = [r for r in results if r["label"] == "DATA"]
    chrome = [r for r in results if r["label"] == "CHROME"]
    leaks = [r for r in data if not r["pseudonymised"]]
    over = [r for r in chrome if r["pseudonymised"]]

    print(f"corpus          : {len(rows)} strings "
          f"({len(data)} DATA, {len(chrome)} CHROME)")
    print(f"packs           : {PACKS}")
    print(f"stages measured : {'detectors + local model' if full else 'detectors only'}")
    print()
    print(f"data-as-literal : {len(leaks)}/{len(data)}")
    for r in leaks[:20]:
        print(f"    crossed: {r['text'][:52]!r}")
    rate = len(over) / max(1, len(chrome))
    print(f"over-redaction  : {len(over)}/{len(chrome)} = {rate:.0%} "
          + ("PASS" if rate <= OVER_REDACTION_MAX
             else f"FAIL (max {OVER_REDACTION_MAX:.0%})"))
    for r in over[:20]:
        print(f"    redacted: {r['text'][:40]!r:44s} by {r['stage']} "
              f"{r['kinds']}")

    print()
    for path in sorted({r.get("path", "text") for r in results}):
        p_rows = [r for r in results if r.get("path", "text") == path]
        p_over = [r for r in p_rows if r["label"] == "CHROME"
                  and r["pseudonymised"]]
        p_chrome = [r for r in p_rows if r["label"] == "CHROME"]
        print(f"  path {path:8s} {len(p_rows):3d} strings, over-redaction "
              f"{len(p_over)}/{len(p_chrome)}")

    if full:
        print()
        for stage in ("detector", "classifier", "registry"):
            caught = [r for r in data if r["stage"] == stage
                      and r["pseudonymised"]]
            cost = [r for r in chrome if r["stage"] == stage
                    and r["pseudonymised"]]
            print(f"  {stage:11s} caught {len(caught):3d} data, "
                  f"over-redacted {len(cost):3d} chrome")

    # Only the full pipeline is held to the leak threshold. Stage 1 alone
    # cannot catch a name, a place or a sentence -- that is why stage 2 exists,
    # and the deny-by-default rule means an unmatched string is pseudonymised
    # unless the model affirmatively calls it chrome. Running detectors-only
    # and reading its leak count as the system's leak count would be measuring
    # a component against the whole system's criterion.
    if full:
        # a leak the deterministic stages should have caught is a bug; a leak
        # only the classifier could have caught is the residual
        hard = [r for r in leaks if DT.regex_hits(r["text"])
                or r.get("path") == "header"]
        residual = [r for r in leaks if r not in hard]
        res_rate = len(residual) / max(1, len(data))
        print(f"\ndeterministic leaks : {len(hard)}/{len(data)} "
              + ("PASS" if not hard else "FAIL"))
        print(f"classifier residual : {len(residual)}/{len(data)} = "
              f"{res_rate:.0%} "
              + ("PASS" if res_rate <= RESIDUAL_MAX
                 else f"FAIL (max {RESIDUAL_MAX:.0%})"))
        for r in residual:
            print(f"    crossed as marked prose: {r['text'][:52]!r}")
        ok = (not hard and res_rate <= RESIDUAL_MAX
              and rate <= OVER_REDACTION_MAX)
        print(f"\n{'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    print(f"\nstage 1 covers {len(data) - len(leaks)}/{len(data)} of the data "
          f"deterministically; the rest is the local model's job, and "
          f"--full measures it.")
    print("PASS (detector stage: over-redaction only)"
          if rate <= OVER_REDACTION_MAX else "FAIL")
    return 0 if rate <= OVER_REDACTION_MAX else 1


if __name__ == "__main__":
    sys.exit(main())
