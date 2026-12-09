"""
The settings every process in the boundary must agree on.

Four processes now read the same configuration: the encoder, the vault, the
verifier and the egress proxy. Each reads it from its own environment on
purpose -- that is what stopped the encoder from being able to tell the others
where the target is (§3.21) -- but the *defaults* have to live in one place.
They did not, and the cost was immediate: the vault defaulted the origin to
the empty string while the encoder defaulted it to the test app, so every
credential was refused as "not permitted on this origin" with nothing
mismatched in sight.

Disagreement here is silent by nature, so each process records the values it
loaded in the audit ledger at startup. If two of them disagree, the chain says
so.

Where the values come from, in order: the environment, then a deployment file
(deployment.json beside this tree, or $AINONYMOUS_CONFIG), then the defaults
here. Environment first because that is how a single run is overridden for a
test; the file is what a deployment actually is, and the point of having one is
that a reviewer can read the whole policy on one page instead of reconstructing
it from a shell script.
"""
import json, os

CONFIG_FILE = os.environ.get(
    "AINONYMOUS_CONFIG",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "deployment.json"))


def _file():
    try:
        d = json.load(open(CONFIG_FILE))
        return {k: v for k, v in d.items() if not k.startswith("_")}
    except Exception:
        return {}


FILE = _file()


def setting(env, key, default):
    """Environment, then the deployment file, then the default."""
    if os.environ.get(env) not in (None, ""):
        return os.environ[env]
    if key in FILE:
        return FILE[key]
    return default


ORIGIN = str(setting("TARGET_ORIGIN", "origin", "http://127.0.0.1:8711"))

# ---------- disclosure mode ----------
# relaxed: a value keeps one pseudonym for the whole session. The model can
#          see that [PERSON_004] appears on three pages, which is how it
#          reasons about a site -- and is also a side channel: equality,
#          frequency and co-occurrence are facts about the data that cross
#          without any string crossing.
# strict:  a value gets a NEW pseudonym on every snapshot, so nothing links
#          across pages; small integers stop being a leaf; counts below the
#          k-anonymity floor are disclosed as "fewer than k" rather than as a
#          magnitude; and the prose cap tightens.
MODE = str(setting("GW_MODE", "mode", "relaxed")).strip().lower()
if MODE not in ("relaxed", "strict"):
    raise SystemExit(f"GW_MODE must be relaxed or strict, not {MODE!r}")
STRICT = MODE == "strict"

# How small a population may be described by a count at all. Below this, a
# figure -- even a bucketed one -- is about individuals: "[MAG_1e0] rows" on a
# page of exceptions says "between one and nine people", and on a small site
# that can be enough. Relaxed mode leaves it off.
K_ANON = int(setting("K_ANON", "k_anon", 5 if STRICT else 0))

# Per-occurrence pseudonyms: the same value gets a different token every time
# it appears, even twice in one table. That closes equality *within* a page as
# well, and makes a column of six identical regions read as six different
# ones. Off by default even in strict mode, because the utility cost is
# severe and should be a deliberate choice -- see §3.27.
PER_OCCURRENCE = str(setting("PER_OCCURRENCE", "per_occurrence", "0")) in (
    "1", "true", "True", "yes")

# Caps on the one channel that carries page-authored text verbatim. A UI label
# is short; an instruction is a sentence, and E4's working payload was eleven
# words. 0 disables a cap.
MAX_PROSE_RUN = int(setting("MAX_PROSE_RUN", "max_prose_run",
                            4 if STRICT else 8))
MAX_PROSE_WORDS = int(setting("MAX_PROSE_WORDS", "max_prose_words", 0))

# Small integers are structure in practice -- page numbers, "1 of 3", a step
# counter -- and navigation depends on them. Above this they must be magnitude
# buckets. A deployment on a small population sets MAX_ORDINAL=0.
MAX_ORDINAL = int(setting("MAX_ORDINAL", "max_ordinal", 0 if STRICT else 99))

# Which detector packs this deployment runs. `base` alone is the default and
# is almost always wrong for a real deployment: §3.22 is about a pack that
# loads but does nothing, and a pack that was never named does less.
PACKS = [p.strip() for p in
         str(setting("DETECTOR_PACKS", "detector_packs", "base")).split(",")
         if p.strip()]

# Whether to ask the local model about a string at all.
#
#   sync  ask it, and wait. What every measurement in this document used.
#   off   do not ask. Every string that the detectors, the registry and the
#         packs have not decided becomes a pseudonym.
#
# `off` exists because of a measurement, not a preference: a real gov.uk
# listing page has ~1,900 unique strings, the local model judges them at about
# 0.9s each, and a cold render of that one page is therefore around half an
# hour (3.37). Deny-by-default on every string does not scale to a real page.
#
# What makes `off` defensible is the central correction (1): the guarantee
# never rested on the classifier. It is there to reduce over-redaction, which
# makes it an optimisation for utility -- and an optimisation can be turned
# off when its price is half an hour a page. The vocabulary then grows through
# the registry and ./provision.py instead.
CLASSIFY = str(setting("CLASSIFY", "classify", "sync")).strip().lower()
if CLASSIFY not in ("sync", "off"):
    raise SystemExit(f"CLASSIFY must be sync or off, not {CLASSIFY!r}")

# Honour what the site's operator has asked automated clients not to fetch
# (gateway/robots.py). On by default: a model driving a browser is an
# automated client whatever the user agent says, and several sites now write
# rules naming AI clients specifically.
ROBOTS = str(setting("ROBOTS", "robots", "1")) in ("1", "true", "True", "yes")
ROBOTS_AGENT = str(setting("ROBOTS_AGENT", "robots_agent", "ClaudeBot"))

# Judge repeated page structures as a slot rather than string by string.
# A table column and a select's options are already slots; a list of cards, a
# definition list and a run of <li> items are slots too, and a per-string
# classifier cannot see that (§3.2). One data verdict condemns the slot.
# COHORT_RUN_MIN is how many repetitions make a pattern, and COHORT_RUN_GAP
# how far apart they may sit in document order -- real markup interleaves, so
# a run of <li> is usually every other node rather than consecutive.
COHORT_RUNS = str(setting("COHORT_RUNS", "cohort_runs", "1")) in (
    "1", "true", "True", "yes")
COHORT_RUN_MIN = int(setting("COHORT_RUN_MIN", "cohort_run_min", 3))
COHORT_RUN_GAP = int(setting("COHORT_RUN_GAP", "cohort_run_gap", 2))

# Retention for the operator-only logs that hold plaintext. 0 keeps them
# forever, which is a choice and should be made deliberately: decisions.jsonl
# is a verbatim record of every string this system has judged.
RETAIN_DAYS = int(setting("RETAIN_DAYS", "retain_days", 0))


def summary():
    return {"origin": ORIGIN, "mode": MODE, "k_anon": K_ANON,
            "cohort_runs": COHORT_RUNS, "robots": ROBOTS,
            "classify": CLASSIFY,
            "packs": ",".join(PACKS), "config_file": os.path.basename(
                CONFIG_FILE) if FILE else "(none)",
            "per_occurrence": PER_OCCURRENCE,
            "max_prose_run": MAX_PROSE_RUN,
            "max_prose_words": MAX_PROSE_WORDS, "max_ordinal": MAX_ORDINAL}
