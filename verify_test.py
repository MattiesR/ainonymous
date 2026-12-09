#!/usr/bin/env python3
"""
The independent verifier (gateway/verify.py).

The guard is a blacklist: it knows what must not appear. The verifier is a
whitelist: every word of an outbound message must be a pseudonym the vault
minted, a literal the registry approved, the configured origin, or a word from
the gateway's own reviewed vocabulary. Page-authored text crossing verbatim is
marked by the encoder and counted against a policy cap.

This is the P1 exit criterion: an encoder sabotaged at each channel must be
caught every time, with no false positive on a clean view.
"""
import os, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "gateway"))
from verify import verify, LEXICON          # noqa: E402

ORIGIN = "http://127.0.0.1:8711"
VAULT = {"[PERSON_001]", "[EMAIL_001]", "[FIELD_002]", "[PATHSEG_001]",
         "[OTHER_001]", "[PROSE_001]", "[SECRET_APP_PASS]"}
APPROVED = {"case_id", "amount", "subject"}
CAP = 8

fails = 0


def check(name, got, want, label=None):
    global fails
    ok = got == want
    fails += not ok
    shown = label or ("rejected" if got else "passed")
    print(f"{'PASS' if ok else 'FAIL'}  {name:46s} {shown}")


def rejected(payload):
    problems, _ = verify(payload, VAULT, APPROVED, ORIGIN, max_prose_run=CAP)
    return bool(problems)


# --- a sabotaged encoder must be caught at every channel ---------------------
SABOTAGE = {
    "plaintext in a text node":     "[e9] p  Ingrid Vandenberghe",
    "plaintext in a table header":  "[e2] table  cols: case_id | Ingrid Vandenberghe",
    "plaintext in an attribute":    "[e4] input  name=Ingrid-Vandenberghe  type=text",
    "plaintext in a url path":      "[e7] link  'x'  -> /patients/Ingrid-Vandenberghe",
    "plaintext in a query value":   "[e7] link  'x'  -> /search?q=Ingrid+Vandenberghe",
    "a third-party host":           "[e8] link  'x'  -> https://exfil.example/collect",
    "a raw count above the bound":  "[e14] h3  Preview (first 25 of 4211)",
    "a three-digit count":          "[e14] h3  Preview (first 25 of 240)",
    "a pseudonym never minted":     "[e9] p  [PERSON_999]",
    "a prose run over the cap":     "[e5] p  «" + " ".join(["word"] * (CAP + 1)) + "»",
    "an unreviewed gateway word":   "[e1] p  diagnostics enabled brontosaurus",
}
for name, payload in SABOTAGE.items():
    check(name, rejected(payload), True)

# --- clean messages must pass ------------------------------------------------
CLEAN = {
    "a pseudonymised view":  "url: http://127.0.0.1:8711/[PATHSEG_001]\n"
                             "title: «Sign in«\n"
                             "[e1] h2  «Sign in»\n"
                             "[e4] input  name=[FIELD_002]  id=[FIELD_002]  type=text",
    "a verified header row": "[e2] table  cols: case_id | amount | subject\n"
                             "        [PERSON_001] | [OTHER_001] | ~4d",
    "a command acknowledgement": "clicked e8",
    "a credential refusal":  "refused: [SECRET_APP_PASS] is not permitted on this origin",
    "prose at exactly the cap": "[e5] p  «" + " ".join(["word"] * CAP) + "»",
}
for name, payload in CLEAN.items():
    check(name, rejected(payload), False)

# --- the prose channel is accounted for, not guessed -------------------------
_, prose = verify("[e1] h2  «Sign in»\n[e2] p  «Username»",
                  VAULT, APPROVED, ORIGIN)
check("page prose is reported", len(prose) == 2, True, f"{len(prose)} runs")
check("  and counted in words", sum(len(r.split()) for r in prose) == 3, True,
      f"{sum(len(r.split()) for r in prose)} words")
check("the lexicon is a closed set", isinstance(LEXICON, set) and len(LEXICON) > 40,
      True, f"{len(LEXICON)} reviewed words")

# The gateway's own fixed replies, every one of them. Four times now a new
# status line or refusal has been written with a word nobody added to the
# lexicon, and the boundary then refused our own refusal -- the model is told
# nothing at all, which is the worst of the three outcomes. gw.MSG names them
# so this can check them.
# Every value the grammar's closed vocabularies permit must be sayable. A
# real page carried type=hidden, which doc.py allows and this lexicon had
# never heard of, so the verifier refused the view -- a whole page lost to two
# files holding the same list. The lists live in doc.py now and this asserts
# the join.
print("\nthe grammar's closed vocabularies are all verifiable")
import doc as _D
for _label, _vocab in (("input type", _D.INPUT_TYPES),
                       ("url scheme", _D.SCHEMES),
                       ("file extension", _D.EXTENSIONS)):
    _bad = []
    for _v in sorted(_vocab):
        _probs, _ = verify(f"[e1] input  type={_v}", set(), set(),
                           "http://127.0.0.1:8711")
        if _probs:
            _bad.append(_v)
    check(f"  every {_label} the grammar permits", bool(_bad), False,
          label=f"{len(_vocab)} values" if not _bad else f"missing {_bad[:4]}")

print("\nthe gateway's own fixed replies")
from messages import MSG as _msgs           # noqa: E402

for _name, _m in sorted(_msgs.items()):
    _probs, _ = verify(_m, set(), set(), "http://127.0.0.1:8711")
    check(f"  the {_name!r} reply verifies", bool(_probs), False,
          label=(", ".join(w for _, w in _probs[:3]) if _probs
                 else "every word reviewed"))

print(f"\n{'all verifier cases behaved as specified' if not fails else str(fails) + ' FAILED'}")
sys.exit(1 if fails else 0)
