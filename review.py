#!/usr/bin/env python3
"""
The registry review queue, for the operator.

Every page literal the gateway could not approve on its own is queued here
with the evidence: how it is shaped, which pages showed it, and whether a
detector fires on it. The operator approves or refuses, and nothing else can:
the vault owns the registry and has no approval op (§3.21), so this works by
editing the operator's own files, which the vault re-reads when they change.
That is not a workaround -- file ownership is what makes the operator's
authority outrank the running processes, and the privilege work in P2 is what
will make it enforceable rather than conventional.

    ./review.py                      what is waiting, with the evidence
    ./review.py --approve case_id subject
    ./review.py --reject "Margot Lambrechts"
    ./review.py --approved           what has been let through so far

Read the warning on approve: an approved literal crosses to the model
provider verbatim, for every page it appears on, until someone removes it.
"""
import json, os, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "gateway"))
from vocab import vocabulary_shape, SAFE_WORDS, CORROBORATE   # noqa: E402
from detectors import regex_hits                              # noqa: E402

LOGS = os.path.join(ROOT, "logs")
APPROVED = os.path.join(LOGS, "vocabulary.json")
REJECTED = os.path.join(LOGS, "vocabulary-rejected.json")
PENDING = os.path.join(LOGS, "schema-pending.json")
SCHEMA = os.path.join(LOGS, "schema.json")


def load(path, default):
    try:
        return json.load(open(path))
    except Exception:
        return default


def save(path, value):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(value, f, indent=1, sort_keys=True)
    os.replace(tmp, path)


def evidence(s, contexts):
    hits = sorted({k for _, _, k, _ in regex_hits(s)})
    shape = vocabulary_shape(s)
    return {
        "contexts": contexts,
        "sightings": len(contexts),
        "machine_shaped": bool(shape),
        "detectors": hits,
        "safe_word": s.lower() in SAFE_WORDS,
        "verdict": ("a detector fires on it -- this is data"
                    if hits else
                    "shipped safe word" if s.lower() in SAFE_WORDS else
                    f"machine-shaped, {len(contexts)}/{CORROBORATE} sightings"
                    if shape else
                    "not machine-shaped: it reads like prose, which is the "
                    "shape a planted payload has"),
    }


def main():
    args = sys.argv[1:]
    pending = load(PENDING, {})
    if isinstance(pending, list):
        pending = {k: [] for k in pending}
    approved = set(load(APPROVED, []))
    rejected = set(load(REJECTED, []))

    if args and args[0] == "--approved":
        print(f"{len(approved)} literal(s) may cross verbatim:")
        for s in sorted(approved):
            print(f"  {s}")
        print(f"\n{len(set(load(SCHEMA, [])) - approved)} more were approved by "
              f"the corroboration rule and recorded in schema.json")
        return 0

    if args and args[0] in ("--approve", "--reject"):
        which, items = args[0], [a for a in args[1:] if a.strip()]
        if not items:
            print(f"usage: ./review.py {which} <literal> [...]")
            return 2
        if which == "--approve":
            print("Approving a literal lets that exact string cross to the "
                  "model provider verbatim,\non every page it appears on, "
                  "until it is removed from vocabulary.json.\n")
            for s in items:
                ev = evidence(s, pending.get(s, []))
                if ev["detectors"]:
                    print(f"  REFUSED {s!r}: a detector claims it "
                          f"({', '.join(ev['detectors'])}). Approving data is "
                          f"not a review decision this tool will carry out.")
                    continue
                approved.add(s)
                pending.pop(s, None)
                print(f"  approved {s!r}  ({ev['verdict']})")
            save(APPROVED, sorted(approved))
        else:
            for s in items:
                rejected.add(s)
                pending.pop(s, None)
                print(f"  refused {s!r} -- it will not be queued again")
            save(REJECTED, sorted(rejected))
        save(PENDING, pending)
        print("\nthe vault re-reads these files when they change, so this "
              "takes effect in the running session")
        return 0

    if not pending:
        print("nothing waiting for review")
        return 0
    print(f"{len(pending)} literal(s) waiting. Approve with "
          f"./review.py --approve <literal>\n")
    rows = sorted(pending.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    for s, contexts in rows:
        ev = evidence(s, contexts)
        print(f"  {s!r}")
        print(f"      {ev['verdict']}")
        print(f"      machine-shaped: {'yes' if ev['machine_shaped'] else 'no'}"
              f"  sightings {ev['sightings']}: "
              f"{', '.join(contexts[:4]) or '(none recorded)'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
