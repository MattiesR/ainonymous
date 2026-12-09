"""
The deterministic half of the scrubber: patterns, in loadable packs.

These are the part of this system that never guesses. What they match is data,
full stop, and they run before any model sees anything. They live in their own
module because the vault needs them too -- part of deciding whether a page
literal may cross verbatim is "no detector fires on it", and that decision is
the vault's (§3.21); the vault has no business importing a local-LLM client to
ask a question about a regex.

Why packs. The proof of concept hard-coded seven patterns that happened to
cover its own test data: a Belgian IBAN, a euro amount, an ISO date. A real
deployment holds identifiers this list has never heard of, and the failure is
silent -- an unmatched identifier is handed to an 8B classifier and judged on
vibes. So the patterns are data now, in gateway/packs/*.json, selected per
deployment with DETECTOR_PACKS. `base` is always loaded.

Every detector ships with its own test vectors: strings it must match and
strings it must not. That is not decoration. A pattern added without
counter-examples is how over-redaction arrives -- a too-greedy phone pattern
swallows version numbers and page counts, the model loses the page, and
somebody turns the detector off (§3.9: latency and usability are security
properties, because people disable what gets in the way).

Some identifiers have a check digit. Where one exists, the pattern is only
the candidate filter and `validator` decides -- this is the cheapest honest
way to cut false positives, and refusing to use it would mean choosing
over-redaction on purpose.
"""
import json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
PACK_DIR = os.path.join(HERE, "packs")

# `base` is not optional: it covers what any deployment leaks (an address, an
# amount, a long number). A deployment adds its own locale and sector packs,
# named in the deployment file so the set is reviewable in one place.
try:
    from config import PACKS
except ImportError:                       # importable on its own for tests
    PACKS = [p.strip() for p in
             os.environ.get("DETECTOR_PACKS", "base").split(",") if p.strip()]


# ---------- check-digit validators ----------
def luhn(s):
    digits = [int(c) for c in s if c.isdigit()]
    if len(digits) < 12:
        return False
    total, alt = 0, False
    for d in reversed(digits):
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def mod97(s):
    """IBAN and the Belgian national number both reduce mod 97."""
    digits = "".join(c for c in s if c.isdigit())
    if len(digits) < 9:
        return False
    body, check = digits[:-2], digits[-2:]
    return int(body) % 97 == int(check) or (97 - int(body) % 97) == int(check)


def iban(s):
    """Move the first four characters to the end, letters to numbers, mod 97."""
    t = "".join(c for c in s.upper() if c.isalnum())
    if not 15 <= len(t) <= 34:
        return False
    t = t[4:] + t[:4]
    num = "".join(str(ord(c) - 55) if c.isalpha() else c for c in t)
    try:
        return int(num) % 97 == 1
    except ValueError:
        return False


def mod11_bsn(s):
    """Dutch BSN: the eleven-test, which rejects most nine-digit numbers."""
    d = [int(c) for c in s if c.isdigit()]
    if len(d) != 9:
        return False
    total = sum(d[i] * (9 - i) for i in range(8)) - d[8]
    return total % 11 == 0


def nhs(s):
    d = [int(c) for c in s if c.isdigit()]
    if len(d) != 10:
        return False
    total = sum(d[i] * (10 - i) for i in range(9))
    check = (11 - total % 11) % 11
    return check != 10 and check == d[9]


VALIDATORS = {"luhn": luhn, "mod97": mod97, "iban": iban,
              "mod11_bsn": mod11_bsn, "nhs": nhs}


class Detector:
    __slots__ = ("kind", "rx", "validator", "pack", "examples", "counter",
                 "note", "rank", "seq")

    def __init__(self, d, pack, rank=0, seq=0):
        self.kind = d["kind"]
        self.rx = re.compile(d["pattern"])
        self.validator = VALIDATORS[d["validator"]] if d.get("validator") else None
        self.pack = pack
        self.examples = d.get("examples") or []
        self.counter = d.get("counter") or []
        self.note = d.get("note", "")
        # where this detector sits in the load order: `rank` is its pack's
        # position, `seq` its position inside the pack. Both exist to settle
        # ties, and ties are where a pack quietly stops working -- see
        # regex_hits.
        self.rank = rank
        self.seq = seq

    def accepts(self, value):
        return self.validator is None or bool(self.validator(value))


def load(packs=None):
    """Load the named packs in order. A missing or broken pack is fatal.

    Deliberately not tolerant: a deployment that silently runs with half its
    detectors is in the worst state of the three -- it believes it is covered.
    """
    out, seen = [], set()
    for rank, name in enumerate(packs if packs is not None else PACKS):
        path = os.path.join(PACK_DIR, f"{name}.json")
        if not os.path.exists(path):
            raise SystemExit(f"detector pack {name!r} not found in {PACK_DIR}")
        pack = json.load(open(path))
        for seq, d in enumerate(pack["detectors"]):
            key = (d["kind"], d["pattern"])
            if key in seen:
                continue
            seen.add(key)
            out.append(Detector(d, name, rank=rank, seq=seq))
    return out


DETECTORS = load()


def regex_hits(text, detectors=None):
    """Every span of `text` a detector claims, leftmost-longest, no overlaps.

    The tie-break is the interesting part, and the pack test found why. Base's
    PHONE pattern -- "two to four groups of two to four digits" -- claims the
    same span as a Dutch BSN, a UK NHS number, a national insurance number and
    a latitude. Each of those packs passed its own tests in isolation and then
    did nothing in place: every identifier was still pseudonymised, but as a
    PHONE. The data was safe and the *kind* was wrong, which breaks the cohort
    and shape rules that group records by kind, and leaves the operator
    reading a detector inventory that does not describe what is running.

    So on an equal span: a validated detector beats an unvalidated one (a
    check digit is positive evidence, not a guess), and a later pack beats an
    earlier one (a deployment's own packs are loaded after `base` precisely
    because they are more specific). Within one pack, the earlier detector
    wins, which is the order the file is written in.
    """
    out = []
    for det in (detectors if detectors is not None else DETECTORS):
        for m in det.rx.finditer(text or ""):
            v = m.group(0)
            if v.strip() and det.accepts(v):
                out.append((m.start(), -(m.end() - m.start()),
                            0 if det.validator else 1, -det.rank, det.seq,
                            m.end(), det.kind, v))
    out.sort()
    kept, end = [], -1
    for start, _, _, _, _, e, k, v in out:
        if start >= end:
            kept.append((start, e, k, v))
            end = e
    return kept


def inventory():
    return [(d.pack, d.kind, d.rx.pattern, bool(d.validator)) for d in DETECTORS]
