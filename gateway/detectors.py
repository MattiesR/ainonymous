"""
The deterministic half of the scrubber, on its own.

These patterns are the part of this system that never guesses: what they match
is data, full stop, and they run before any model sees anything. They live in
their own module because the vault needs them too -- the registry decides
whether a page literal may cross verbatim, and part of that decision is "no
detector fires on it". That decision moved into the vault process (§3.21), and
the vault has no business importing a local-LLM client in order to ask a
question about a regex.
"""
import re

DETECTORS = [
    ("EMAIL",   re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("IBAN",    re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?\d{4}){2,5}\b")),

    ("MONEY",   re.compile(r"(?:EUR|USD|GBP|€|\$|£)\s?\d[\d.,]*|\b\d[\d.,]*\s?(?:EUR|USD|GBP|€)\b")),
    ("ACCTID",  re.compile(r"\b[A-Z]{2,5}-\d{3,}\b")),
    ("DATE",    re.compile(r"\b\d{4}-\d{2}-\d{2}\b")),
    ("PHONE",   re.compile(r"(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?){2,4}\d{2,4}")),
    ("NUMBER",  re.compile(r"\b\d{3,}\b")),
]

def regex_hits(text):
    out = []
    for kind, rx in DETECTORS:
        for m in rx.finditer(text):
            if m.group(0).strip():
                out.append((m.start(), m.end(), kind, m.group(0)))
    # keep leftmost-longest, drop overlaps
    out.sort(key=lambda t: (t[0], -(t[1] - t[0])))
    kept, end = [], -1
    for s, e, k, v in out:
        if s >= end:
            kept.append((s, e, k, v)); end = e
    return kept

