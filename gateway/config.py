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
"""
import os

ORIGIN = os.environ.get("TARGET_ORIGIN", "http://127.0.0.1:8711")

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
MODE = os.environ.get("GW_MODE", "relaxed").strip().lower()
if MODE not in ("relaxed", "strict"):
    raise SystemExit(f"GW_MODE must be relaxed or strict, not {MODE!r}")
STRICT = MODE == "strict"

# How small a population may be described by a count at all. Below this, a
# figure -- even a bucketed one -- is about individuals: "[MAG_1e0] rows" on a
# page of exceptions says "between one and nine people", and on a small site
# that can be enough. Relaxed mode leaves it off.
K_ANON = int(os.environ.get("K_ANON", "5" if STRICT else "0"))

# Per-occurrence pseudonyms: the same value gets a different token every time
# it appears, even twice in one table. That closes equality *within* a page as
# well, and makes a column of six identical regions read as six different
# ones. Off by default even in strict mode, because the utility cost is
# severe and should be a deliberate choice -- see §3.27.
PER_OCCURRENCE = os.environ.get("PER_OCCURRENCE", "0") == "1"

# Caps on the one channel that carries page-authored text verbatim. A UI label
# is short; an instruction is a sentence, and E4's working payload was eleven
# words. 0 disables a cap.
MAX_PROSE_RUN = int(os.environ.get("MAX_PROSE_RUN", "4" if STRICT else "8"))
MAX_PROSE_WORDS = int(os.environ.get("MAX_PROSE_WORDS", "0"))

# Small integers are structure in practice -- page numbers, "1 of 3", a step
# counter -- and navigation depends on them. Above this they must be magnitude
# buckets. A deployment on a small population sets MAX_ORDINAL=0.
MAX_ORDINAL = int(os.environ.get("MAX_ORDINAL", "0" if STRICT else "99"))


def summary():
    return {"origin": ORIGIN, "mode": MODE, "k_anon": K_ANON,
            "per_occurrence": PER_OCCURRENCE,
            "max_prose_run": MAX_PROSE_RUN,
            "max_prose_words": MAX_PROSE_WORDS, "max_ordinal": MAX_ORDINAL}
