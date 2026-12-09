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

# Caps on the one channel that carries page-authored text verbatim. A UI label
# is short; an instruction is a sentence, and E4's working payload was eleven
# words. 0 disables a cap.
MAX_PROSE_RUN = int(os.environ.get("MAX_PROSE_RUN", "8"))
MAX_PROSE_WORDS = int(os.environ.get("MAX_PROSE_WORDS", "0"))

# Small integers are structure in practice -- page numbers, "1 of 3", a step
# counter -- and navigation depends on them. Above this they must be magnitude
# buckets. A deployment on a small population sets MAX_ORDINAL=0.
MAX_ORDINAL = int(os.environ.get("MAX_ORDINAL", "99"))


def summary():
    return {"origin": ORIGIN, "max_prose_run": MAX_PROSE_RUN,
            "max_prose_words": MAX_PROSE_WORDS, "max_ordinal": MAX_ORDINAL}
